// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold_controller: the khold volume state machine the EC2 module runs on
// each volume group's Raft leader (.kiro/specs/khold-block-service/ task 11,
// Requirements 6.1, 6.5, 6.7 and 18; ec2-compatible-api design "The
// volume master runs on the volume group's leader"). It is the only
// authority over a volume's layout and decides, and only it decides:
//
//   placement     a new volume's width and members (placement.hpp), with
//                 its columns and leader budgets reserved.
//   layouts       every change of members, attachments, size, QoS or
//                 flags is the volume's layout at epoch + 1, published as
//                 one VolumeLayout per recipient server (members, then the
//                 attachments' servers), unsigned: the transport signs.
//   attachments   each attach takes a new generation (at most 16
//                 attachments, a second read-write one only with
//                 multi-attach); detach retires it. An attach or detach is
//                 complete once every stripe group of the volume has
//                 committed a layout at or past its epoch (Requirement
//                 6.5), as the groups' status reports say; only then is a
//                 generation fenced (6.7).
//   keys          each attach sends the volume key to the attaching server
//                 alone, before the layout that names it goes out.
//   erasure       when a lineage has no volume left its key is destroyed
//                 once, and the lineage is never reused.
//
// Decisions first (Requirement 18.2): every change goes to the transport
// as a Decision to commit, and the controller acts on it (state, keys,
// layouts) only when the host calls committed(). A host that runs it on a
// Raft leader commits decisions to its log; a new leader rebuilds the
// controller from export_state() as committed, and resends layouts on
// tick() to members that have not reported them applied.
//
// Single-threaded and deterministic: time is passed in, and the only
// outputs are Transport calls.
//
// Replacements (Requirements 4.4, 9.6, 10.2, 10.3, 10.5, 10.6): tick()
// replaces a replica whose store or drive failed, that its group's leader
// has held lagging for longer than the resync window, that sits on a
// server the operator declared lost or is draining, or that the operator
// asked to move; and moves one group at a time off a drive above the
// refusal watermark. Silence to the controller alone replaces nothing: the
// server is only `unreachable_from_controller` until its groups' leaders
// say it lags. A replacement is the next layout with the old member
// swapped for a newly placed one; the group's leader adds it as a
// learner, rebuilds it, promotes it and only then removes the old member
// (handing leadership over first if it leads), so the old member's column
// stays reserved until the new one reports itself in sync. Groups with
// the fewest in-sync data replicas go first, at most one move per group
// at a time, and no server is source or target of more than
// `max_rebuilds_per_server` rebuilds at once, which spreads a server
// loss's rebuilds over many sources and targets.
//
// Scrubs are not scheduled here: each node paces its own drives
// (scrub.hpp, task 12) so every replica is read within the period.
//
// Mirror migrations (task 18, Requirements 15.3 and 15.5; design "Mirror
// migration between backends"): one committed MigrationRecord per
// migration moves through prepare, mirror (attached volumes only), copy
// and cut_over, or stop. The controller publishes each khold end's
// layout for the state (mirror flags, phase, peer), advances when every
// khold end has committed it and the host says the hold end has acted on
// it, and records the copier's progress mark so that a new leader resumes
// the copy there. An attached volume leaves mirror for copy only once
// every attachment's initiator has also reported that it writes to both
// ends (AttachmentState::mirroring): the khold members applying the epoch
// says nothing about the initiators, and a guest write the copier read
// past before its initiator mirrored would reach only the source and be
// lost at cut-over. Cut-over is one committed state: the target's layout
// drops the mirror, the source's drops its attachments (fencing their
// generations), and the source is deleted once fenced. Stop before
// cut-over drops the mirror and deletes the target; after cut-over, a
// reverse is a new migration the other way. While a volume migrates its
// attachments and size are frozen (Error::migrating).

#include <kythira/khold/controller/placement.hpp>
#include <kythira/khold/khold_proto.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::khold::controller {

using Time = std::chrono::milliseconds;  // any monotonic origin

// One attachment's claim to the lineage key: the transport has KMS wrap
// it to `server_id`'s helm transport key.
struct KeyGrant {
    std::uint64_t server_id{0};
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t attachment_id{0};
    std::uint32_t generation{0};
    friend auto operator==(const KeyGrant&, const KeyGrant&) -> bool = default;
};

// A replica that left the layout at `epoch` for `replacement`; its column
// stays reserved until the replacement reports itself in sync.
struct Retiring {
    std::uint16_t group{0};  // index in the layout
    MemberPlacement member;
    std::uint64_t replacement{0};  // server
    std::uint64_t source{0};       // the in-sync data replica it rebuilds from
    std::uint64_t epoch{0};
    friend auto operator==(const Retiring&, const Retiring&) -> bool = default;
};

// One end of a mirror migration: a hold volume or a khold one.
struct MirrorEnd {
    proto::MirrorBackend backend{proto::MirrorBackend::none};
    std::uint64_t volume_id{0};
    friend auto operator==(const MirrorEnd&, const MirrorEnd&) -> bool = default;
};

enum class MigrationState : std::uint8_t {
    prepare = 1,   // the target exists, fenced to the copier and the attachments
    mirror = 2,    // initiators write to both ends (attached volumes)
    copy = 3,      // the copier fills the target with hydrate writes
    cut_over = 4,  // the target alone serves; the source is fenced, then deleted
    stop = 5,      // abandoned before cut-over: the source alone; the target goes
};

// A migration as committed.
struct MigrationRecord {
    std::uint64_t id{0};
    MirrorEnd source;
    MirrorEnd target;
    MigrationState state{MigrationState::prepare};
    bool attached{false};  // the volume had attachments at the start: mirror
    std::uint64_t capacity_blocks{0};
    // The copier's progress mark: blocks [0, copied_blocks) are on the
    // target (hydrated or written by the guest through the mirror).
    std::uint64_t copied_blocks{0};
    // The volume's attachments at the start, by ID (fixed: attach and
    // detach are refused while it migrates). Their servers hear every
    // khold end's layout until the migration ends, including the one that
    // drops them at cut-over or a stop, which is how an initiator learns
    // that a mirror is over.
    std::vector<proto::VolumeAttachment> attachments;
    friend auto operator==(const MigrationRecord&, const MigrationRecord&) -> bool = default;
};

// What the controller wants committed before it acts.
struct Decision {
    enum class Kind : std::uint8_t {
        layout,           // the volume's next layout (a new volume at epoch 1)
        delete_volume,    // the volume and its reservations go
        erase_lineage,    // the lineage's key is destroyed; its IDs never return
        drain,            // server_id takes nothing new; its replicas move off
        undrain,          // server_id takes placements again
        server_lost,      // the operator declared server_id lost: replace at once
        migration,        // a mirror migration's next committed state (or its end)
        cordon,           // server_id takes nothing new; its replicas stay
        uncordon,         // server_id takes placements again (unless draining)
        server_returned,  // a lost server_id, drained, is back and empty
    };
    Kind kind{Kind::layout};
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t server_id{0};  // drain, undrain, server_lost, cordon, ...
    std::optional<proto::VolumeLayout> layout;
    // Per group, the preferred leader (its leader budget is reserved there).
    std::vector<std::uint64_t> leaders;
    // A new attachment's key, sent before the layout naming it.
    std::optional<KeyGrant> grant;
    // Replicas this layout replaces.
    std::vector<Retiring> retiring;
    // migration: the record as it is to be (absent with migration_done).
    std::optional<MigrationRecord> migration;
    std::uint64_t migration_id{0};
    bool migration_done{false};
    // delete_volume of a migration's end that no longer serves, whose
    // other end is on hold: the lineage lives on there, so its key stays.
    bool keep_lineage{false};
    friend auto operator==(const Decision&, const Decision&) -> bool = default;
};

class Transport {
public:
    Transport() = default;
    Transport(const Transport&) = delete;
    auto operator=(const Transport&) -> Transport& = delete;
    Transport(Transport&&) = delete;
    auto operator=(Transport&&) -> Transport& = delete;
    virtual ~Transport() = default;

    // Commit `d` (a Raft entry, say), then call Controller::committed(d).
    virtual auto propose(const Decision& d) -> void = 0;
    // One layout for `layout.server_id`, unsigned (key_id set): sign it
    // and send it on that server's controller link.
    virtual auto send_layout(const proto::VolumeLayout& layout) -> void = 0;
    // `server` holds a replica or attachment of a deleted volume.
    virtual auto send_volume_deleted(std::uint64_t server, std::uint64_t volume) -> void = 0;
    virtual auto send_volume_key(const KeyGrant& grant) -> void = 0;
    virtual auto destroy_lineage_key(std::uint64_t lineage) -> void = 0;
    // A migration's committed state changed (or it ended: `done`). The
    // host tells the hold volume master about hold ends, and runs the
    // copier in state copy from `copied_blocks`.
    virtual auto migration_changed(const MigrationRecord& m, bool done) -> void {
        (void)m;
        (void)done;
    }
};

// A volume class's policy as numbers (design "Striping"; Requirement 5.1).
struct VolumeClass {
    std::uint32_t iops{16'000};
    std::uint32_t mib_per_s{1000};
    std::uint8_t data_replicas{2};
    std::uint8_t witnesses{1};
    proto::CommitRule commit_rule{proto::CommitRule::all_in_sync};
    bool multi_attach_allowed{false};
    friend auto operator==(const VolumeClass&, const VolumeClass&) -> bool = default;
};

// gp3-like: two data replicas and a witness.
[[nodiscard]] inline auto general_class() -> VolumeClass {
    return {};
}
// io2-like: three data replicas.
[[nodiscard]] inline auto provisioned_class() -> VolumeClass {
    return {.iops = 64'000,
            .mib_per_s = 2000,
            .data_replicas = 3,
            .witnesses = 0,
            .commit_rule = proto::CommitRule::all_in_sync,
            .multi_attach_allowed = true};
}

struct VolumeSpec {
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{proto::block_size_4096};
    std::uint32_t stripe_unit{std::uint32_t{1} << 20U};
    VolumeClass volume_class{};
    bool multi_attach{false};
};

// A migration to start: its ends and, for a khold target, the volume to
// create (same lineage, size and block size as the source).
struct MigrationSpec {
    std::uint64_t id{0};
    MirrorEnd source;
    MirrorEnd target;
    std::optional<VolumeSpec> target_volume;  // a khold target
    // A hold source's size and attachments (a khold source's are known).
    std::uint64_t capacity_blocks{0};
    std::vector<proto::VolumeAttachment> attachments;
};

struct Options {
    proto::KeyId key_id{1};  // the controller key the transport signs with
    proto::LayoutTimings timings{1000, 1000, 900};
    std::uint8_t group_skew_pct{100};  // Requirement 13.1: limit / G x (1 + 100 %)
    Time retry{1000};                  // layout resend interval
    // A server not heard from for this long is unreachable_from_controller.
    Time silent_after{10'000};
    // Rebuilds one server may be source or target of at once (10.3).
    std::size_t max_rebuilds_per_server{2};
};

// Why a replica is being replaced.
enum class MoveReason : std::uint8_t {
    store_failed,  // media_error, a failed drive, or checksum_unrepairable
    lagging,       // held lagging by its leader past the resync window
    server_lost,   // the operator declared its server lost
    drain,         // its server is draining
    drive_full,    // its drive is above the refusal watermark
    requested,     // move_replica()
};

enum class ServerHealth : std::uint8_t {
    ok,
    unreachable_from_controller,  // silent to the controller (9.6)
    draining,
    lost,
    cordoned,  // takes nothing new, keeps what it holds
};

// Why a replica on a draining server cannot move yet.
enum class StuckReason : std::uint8_t {
    no_target,  // no server that accepts can take it (Requirement 10.5)
    no_source,  // no other in-sync data replica to rebuild from (9.8)
};

// One replica a drain has not moved off yet.
struct DrainReplica {
    std::uint64_t volume_id{0};
    std::uint16_t group{0};  // index in the layout
    std::uint64_t group_id{0};
    proto::MemberKind kind{proto::MemberKind::data};
    bool moving{false};  // a replacement is placed and rebuilding
    std::optional<StuckReason> stuck;
    friend auto operator==(const DrainReplica&, const DrainReplica&) -> bool = default;
};

// What is left on a server (Requirement 10.6), for a drain's poll.
struct DrainProgress {
    std::vector<DrainReplica> replicas;  // by volume, then group
    [[nodiscard]] auto empty() const -> bool { return replicas.empty(); }
    [[nodiscard]] auto moving() const -> std::size_t {
        return static_cast<std::size_t>(std::ranges::count_if(replicas, &DrainReplica::moving));
    }
    [[nodiscard]] auto stuck(StuckReason why) const -> std::size_t {
        return static_cast<std::size_t>(
            std::ranges::count_if(replicas, [&](const auto& r) { return r.stuck == why; }));
    }
    friend auto operator==(const DrainProgress&, const DrainProgress&) -> bool = default;
};

// Whether every group holding a replica on a server keeps its quorum and
// an in-sync data copy without it, for one absence (one reboot).
enum class AbsenceVerdict : std::uint8_t {
    ok,       // every group keeps a quorum and an in-sync data copy
    wait,     // not now: a member elsewhere is catching up or rebuilding
    refused,  // not without losing a group's quorum or its only copy
};
struct AbsenceGroup {
    std::uint64_t volume_id{0};
    std::uint16_t group{0};
    std::uint64_t group_id{0};
    AbsenceVerdict verdict{AbsenceVerdict::ok};
    friend auto operator==(const AbsenceGroup&, const AbsenceGroup&) -> bool = default;
};
struct AbsenceCheck {
    AbsenceVerdict verdict{AbsenceVerdict::ok};
    std::vector<AbsenceGroup> blocking;  // groups that are not ok
    friend auto operator==(const AbsenceCheck&, const AbsenceCheck&) -> bool = default;
};

enum class Error : std::uint8_t {
    bad_spec,
    duplicate_volume,
    unknown_volume,
    erased_lineage,  // its key was destroyed; IDs are never reused
    placement,       // see the PlacementError
    attachment_limit,
    duplicate_attachment,
    unknown_attachment,
    multi_attach_needed,  // a second read-write attachment without multi-attach
    attached,             // delete with attachments left
    shrink,               // volumes only grow
    pending,              // a decision about this volume is not committed yet
    no_space,             // a grow that a member's drive cannot hold
    unknown_member,       // move_replica of a server not in that group
    unknown_server,
    migrating,  // the volume is an end of a migration
    unknown_migration,
    bad_state,  // the migration is past the point the call needs
};

[[nodiscard]] constexpr auto to_string(Error e) noexcept -> const char* {
    switch (e) {
        case Error::bad_spec:
            return "bad_spec";
        case Error::duplicate_volume:
            return "duplicate_volume";
        case Error::unknown_volume:
            return "unknown_volume";
        case Error::erased_lineage:
            return "erased_lineage";
        case Error::placement:
            return "placement";
        case Error::attachment_limit:
            return "attachment_limit";
        case Error::duplicate_attachment:
            return "duplicate_attachment";
        case Error::unknown_attachment:
            return "unknown_attachment";
        case Error::multi_attach_needed:
            return "multi_attach_needed";
        case Error::attached:
            return "attached";
        case Error::shrink:
            return "shrink";
        case Error::pending:
            return "pending";
        case Error::no_space:
            return "no_space";
        case Error::unknown_member:
            return "unknown_member";
        case Error::unknown_server:
            return "unknown_server";
        case Error::migrating:
            return "migrating";
        case Error::unknown_migration:
            return "unknown_migration";
        case Error::bad_state:
            return "bad_state";
    }
    return "unknown";
}

// A volume as committed: everything export_state() carries.
struct VolumeRecord {
    proto::VolumeLayout layout;                      // server_id: its first member
    std::vector<std::uint64_t> leaders;              // per group, the preferred leader
    std::map<std::uint32_t, std::uint64_t> retired;  // generation -> epoch without it
    std::uint32_t next_generation{1};
    std::map<std::uint64_t, std::uint64_t> attached_at;  // attachment -> epoch granting it
    std::vector<Retiring> retiring;
    friend auto operator==(const VolumeRecord&, const VolumeRecord&) -> bool = default;
};

struct ControllerState {
    std::vector<VolumeRecord> volumes;        // ascending volume_id
    std::vector<std::uint64_t> erased;        // ascending lineage IDs
    std::vector<std::uint64_t> draining;      // ascending server IDs
    std::vector<std::uint64_t> lost;          // ascending server IDs
    std::vector<MigrationRecord> migrations;  // ascending IDs
    std::vector<std::uint64_t> cordoned;      // ascending server IDs
    friend auto operator==(const ControllerState&, const ControllerState&) -> bool = default;
};

class Controller {
public:
    Controller(Transport& transport, Inventory& inventory, Options options = {})
        : _transport{&transport}, _inventory{&inventory}, _options{options} {}

    // ---- volumes -------------------------------------------------------

    // Places the volume and proposes its first layout. Refused when no
    // placement carries the class's limits (Requirement 12.2).
    [[nodiscard]] auto create_volume(const VolumeSpec& spec, Time now)
        -> std::expected<void, Error> {
        return create(spec, now, {});
    }

    // ---- mirror migrations (task 18) -------------------------------------

    // Starts a migration: creates a khold target (its layout a mirror
    // target, with the source's attachments), marks a khold source, and
    // commits the record in state prepare.
    [[nodiscard]] auto start_migration(const MigrationSpec& m, Time now)
        -> std::expected<void, Error> {
        using B = proto::MirrorBackend;
        const auto known = [](B b) { return b == B::hold || b == B::khold; };
        if (m.id == 0 || !known(m.source.backend) || !known(m.target.backend) ||
            (m.source.backend != B::khold && m.target.backend != B::khold) ||
            m.source.volume_id == 0 || m.target.volume_id == 0 ||
            (m.source.backend == m.target.backend && m.source.volume_id == m.target.volume_id) ||
            (m.target.backend == B::khold) != m.target_volume.has_value()) {
            return std::unexpected(Error::bad_spec);
        }
        if (_migrations.contains(m.id) || _proposed_migrations.contains(m.id)) {
            return std::unexpected(Error::duplicate_volume);
        }
        for (const auto& end : {m.source, m.target}) {
            if (end.backend == B::khold && migrating(end.volume_id)) {
                return std::unexpected(Error::migrating);
            }
        }
        MigrationRecord r;
        r.id = m.id;
        r.source = m.source;
        r.target = m.target;
        r.capacity_blocks = m.capacity_blocks;
        std::vector<proto::VolumeAttachment> attachments = m.attachments;
        std::uint32_t block_size = 0;
        std::uint64_t lineage = 0;
        if (m.source.backend == B::khold) {
            auto v = settled(m.source.volume_id);
            if (!v) {
                return std::unexpected(v.error());
            }
            r.capacity_blocks = (*v)->layout.capacity_blocks;
            attachments = (*v)->layout.attachments;
            block_size = (*v)->layout.block_size;
            lineage = (*v)->layout.lineage_id;
        }
        if (r.capacity_blocks == 0) {
            return std::unexpected(Error::bad_spec);
        }
        r.attached = !attachments.empty();
        r.attachments = attachments;
        std::ranges::sort(r.attachments, {}, &proto::VolumeAttachment::attachment_id);
        if (m.target.backend == B::khold) {
            const auto& t = *m.target_volume;
            if (t.volume_id != m.target.volume_id || t.capacity_blocks != r.capacity_blocks ||
                (block_size != 0 && t.block_size != block_size) ||
                (lineage != 0 && t.lineage_id != lineage)) {
                return std::unexpected(Error::bad_spec);
            }
            auto made = create(t, now, [&](proto::VolumeLayout& l) {
                l.attachments = attachments;
                std::ranges::sort(l.attachments, {}, &proto::VolumeAttachment::attachment_id);
                l.flags |= proto::layout_flags::mirror_target;
                l.mirror = {m.source.backend, proto::MirrorPhase::prepare, m.source.volume_id};
            });
            if (!made) {
                return made;
            }
        }
        propose_migration(r, false);
        return {};
    }

    // The copier's progress: [0, blocks) are on the target. Committed so
    // that a new leader's copier resumes there.
    [[nodiscard]] auto copy_progress(std::uint64_t id, std::uint64_t blocks)
        -> std::expected<void, Error> {
        const auto it = _migrations.find(id);
        if (it == _migrations.end()) {
            return std::unexpected(Error::unknown_migration);
        }
        if (it->second.state != MigrationState::copy) {
            return std::unexpected(Error::bad_state);
        }
        if (blocks <= it->second.copied_blocks || _proposed_migrations.contains(id)) {
            return {};  // nothing new, or the next mark goes with the next call
        }
        auto r = it->second;
        r.copied_blocks = std::min(blocks, r.capacity_blocks);
        propose_migration(r, false);
        return {};
    }

    // The copier finished: cut over once every end holds state copy.
    [[nodiscard]] auto copy_complete(std::uint64_t id, Time now) -> std::expected<void, Error> {
        const auto it = _migrations.find(id);
        if (it == _migrations.end()) {
            return std::unexpected(Error::unknown_migration);
        }
        if (it->second.state != MigrationState::copy || !ends_settled(it->second, now)) {
            return std::unexpected(Error::bad_state);
        }
        if (_proposed_migrations.contains(id)) {
            return std::unexpected(Error::pending);
        }
        auto r = it->second;
        r.copied_blocks = r.capacity_blocks;
        r.state = MigrationState::cut_over;
        propose_migration(r, false);
        return {};
    }

    // Abandons the migration before cut-over: the source alone serves.
    [[nodiscard]] auto stop_migration(std::uint64_t id) -> std::expected<void, Error> {
        const auto it = _migrations.find(id);
        if (it == _migrations.end()) {
            return std::unexpected(Error::unknown_migration);
        }
        if (it->second.state == MigrationState::cut_over) {
            return std::unexpected(Error::bad_state);  // reverse: a new migration
        }
        if (it->second.state == MigrationState::stop) {
            return {};
        }
        if (_proposed_migrations.contains(id)) {
            return std::unexpected(Error::pending);
        }
        auto r = it->second;
        r.state = MigrationState::stop;
        propose_migration(r, false);
        return {};
    }

    // The host's word that the hold volume master acted on the
    // migration's state `s` (its layout or mirror flags, a delete).
    auto hold_end_ready(std::uint64_t id, MigrationState s) -> void { _hold_ready[id] = s; }

    [[nodiscard]] auto migration(std::uint64_t id) const -> const MigrationRecord* {
        const auto it = _migrations.find(id);
        return it == _migrations.end() ? nullptr : &it->second;
    }

    // The khold volume is an end of a migration.
    [[nodiscard]] auto migrating(std::uint64_t volume) const -> bool {
        return std::ranges::any_of(
                   _migrations, [&](const auto& kv) { return is_khold_end(kv.second, volume); }) ||
               std::ranges::any_of(_proposed_migration_ends, [&](const auto& kv) {
                   return kv.second.first == volume || kv.second.second == volume;
               });
    }

private:
    [[nodiscard]] auto create(const VolumeSpec& spec, Time now,
                              const std::function<void(proto::VolumeLayout&)>& adjust)
        -> std::expected<void, Error> {
        if (spec.volume_id == 0 || spec.lineage_id == 0 || spec.capacity_blocks == 0 ||
            spec.volume_id >= (std::uint64_t{1} << 57U) ||
            (spec.block_size != proto::block_size_512 &&
             spec.block_size != proto::block_size_4096)) {
            return std::unexpected(Error::bad_spec);
        }
        if (_volumes.contains(spec.volume_id) || _pending_new.contains(spec.volume_id)) {
            return std::unexpected(Error::duplicate_volume);
        }
        if (std::ranges::binary_search(_erased, spec.lineage_id)) {
            return std::unexpected(Error::erased_lineage);
        }
        const VolumeRequest req{.capacity_bytes = spec.capacity_blocks * spec.block_size,
                                .iops = spec.volume_class.iops,
                                .mib_per_s = spec.volume_class.mib_per_s,
                                .data_replicas = spec.volume_class.data_replicas,
                                .witnesses = spec.volume_class.witnesses};
        auto placed = _inventory->place(req);
        if (!placed) {
            _last_placement_error = placed.error();
            return std::unexpected(Error::placement);
        }
        proto::VolumeLayout l;
        l.key_id = _options.key_id;
        l.volume_id = spec.volume_id;
        l.epoch = 1;
        l.lineage_id = spec.lineage_id;
        l.capacity_blocks = spec.capacity_blocks;
        l.block_size = spec.block_size;
        l.stripe_unit = spec.stripe_unit;
        l.flags = spec.multi_attach ? proto::layout_flags::multi_attach : 0;
        l.commit_rule = spec.volume_class.commit_rule;
        l.group_skew_pct = _options.group_skew_pct;
        l.qos = {spec.volume_class.iops, spec.volume_class.mib_per_s, spec.volume_class.iops,
                 spec.volume_class.mib_per_s};
        l.timings = _options.timings;
        if (adjust) {
            adjust(l);
        }
        Decision d;
        d.kind = Decision::Kind::layout;
        d.volume_id = spec.volume_id;
        d.lineage_id = spec.lineage_id;
        for (std::size_t g = 0; g < placed->groups.size(); ++g) {
            proto::StripeGroup sg;
            sg.group_id = group_id_of(spec.volume_id, g);
            sg.members = to_layout_members(placed->groups[g], *_inventory);
            l.groups.push_back(std::move(sg));
            d.leaders.push_back(placed->groups[g].members.front().server_id);
        }
        l.server_id = l.groups.front().members.front().server_id;
        d.layout = std::move(l);
        // Reserved now, so that the next placement sees it before this one
        // commits; a controller rebuilt from committed state reserves what
        // committed.
        _inventory->reserve(*placed);
        _pending_new[spec.volume_id] = *placed;
        _last_placement_error.reset();
        propose(d, now);
        return {};
    }

public:
    // A new attachment; returns its generation. Complete once attached().
    [[nodiscard]] auto attach(std::uint64_t volume, std::uint64_t attachment_id,
                              std::uint64_t server, proto::AttachMode mode, Time now)
        -> std::expected<std::uint32_t, Error> {
        auto v = settled(volume);
        if (!v) {
            return std::unexpected(v.error());
        }
        auto& rec = **v;
        const auto& atts = rec.layout.attachments;
        if (migrating(volume)) {
            return std::unexpected(Error::migrating);
        }
        if (attachment_id == 0 || server == 0) {
            return std::unexpected(Error::bad_spec);
        }
        if (std::ranges::find(atts, attachment_id, &proto::VolumeAttachment::attachment_id) !=
            atts.end()) {
            return std::unexpected(Error::duplicate_attachment);
        }
        if (atts.size() >= proto::max_volume_attachments) {
            return std::unexpected(Error::attachment_limit);
        }
        const bool multi = (rec.layout.flags & proto::layout_flags::multi_attach) != 0;
        if (mode == proto::AttachMode::rw && !multi && std::ranges::any_of(atts, [](const auto& a) {
                return a.mode == proto::AttachMode::rw;
            })) {
            return std::unexpected(Error::multi_attach_needed);
        }
        auto next = next_layout(rec);
        const auto generation = rec.next_generation;
        next.attachments.push_back({attachment_id, server, generation, mode});
        std::ranges::sort(next.attachments, {}, &proto::VolumeAttachment::attachment_id);
        auto d = layout_decision(rec, std::move(next));
        d.grant = KeyGrant{server, volume, rec.layout.lineage_id, attachment_id, generation};
        propose(d, now);
        return generation;
    }

    // Retires the attachment's generation. Its server may be unplugged,
    // and the volume attached elsewhere, once generation_fenced().
    [[nodiscard]] auto detach(std::uint64_t volume, std::uint64_t attachment_id, Time now)
        -> std::expected<void, Error> {
        auto v = settled(volume);
        if (!v) {
            return std::unexpected(v.error());
        }
        auto& rec = **v;
        if (migrating(volume)) {
            return std::unexpected(Error::migrating);
        }
        auto next = next_layout(rec);
        const auto it = std::ranges::find(next.attachments, attachment_id,
                                          &proto::VolumeAttachment::attachment_id);
        if (it == next.attachments.end()) {
            return std::unexpected(Error::unknown_attachment);
        }
        next.attachments.erase(it);
        propose(layout_decision(rec, std::move(next)), now);
        return {};
    }

    // Grows the volume (never shrinks it); each data replica's column
    // grows on its drive, refused when a drive cannot hold it.
    [[nodiscard]] auto resize(std::uint64_t volume, std::uint64_t capacity_blocks, Time now)
        -> std::expected<void, Error> {
        auto v = settled(volume);
        if (!v) {
            return std::unexpected(v.error());
        }
        auto& rec = **v;
        if (migrating(volume)) {
            return std::unexpected(Error::migrating);
        }
        if (capacity_blocks < rec.layout.capacity_blocks) {
            return std::unexpected(Error::shrink);
        }
        auto grown = placement_of(rec);
        const auto old = grown;
        grown.column_bytes = column_bytes(capacity_blocks, rec.layout);
        _inventory->release(old);
        if (!fits(grown)) {
            _inventory->reserve(old);
            return std::unexpected(Error::no_space);
        }
        _inventory->reserve(grown);
        _pending_change[volume] = {old, grown, {}};
        auto next = next_layout(rec);
        next.capacity_blocks = capacity_blocks;
        propose(layout_decision(rec, std::move(next)), now);
        return {};
    }

    [[nodiscard]] auto set_qos(std::uint64_t volume, const proto::VolumeQos& qos, Time now)
        -> std::expected<void, Error> {
        auto v = settled(volume);
        if (!v) {
            return std::unexpected(v.error());
        }
        if (qos.iops == 0 || qos.mib_per_s == 0 || qos.burst_iops < qos.iops ||
            qos.burst_mib < qos.mib_per_s) {
            return std::unexpected(Error::bad_spec);
        }
        auto next = next_layout(**v);
        next.qos = qos;
        propose(layout_decision(**v, std::move(next)), now);
        return {};
    }

    [[nodiscard]] auto delete_volume(std::uint64_t volume, Time now) -> std::expected<void, Error> {
        if (migrating(volume)) {
            return std::unexpected(Error::migrating);
        }
        return delete_now(volume, now);
    }

    // ---- servers and replicas -------------------------------------------

    // Requirement 10.6: the server takes nothing new and every replica on
    // it moves off; drained() says when it is empty.
    [[nodiscard]] auto drain(std::uint64_t server, Time now) -> std::expected<void, Error> {
        return server_decision(Decision::Kind::drain, server, now);
    }
    [[nodiscard]] auto undrain(std::uint64_t server, Time now) -> std::expected<void, Error> {
        return server_decision(Decision::Kind::undrain, server, now);
    }
    // The operator says the server will not return: its replicas are
    // replaced without waiting for the resync window.
    [[nodiscard]] auto declare_lost(std::uint64_t server, Time now) -> std::expected<void, Error> {
        return server_decision(Decision::Kind::server_lost, server, now);
    }

    // The server takes nothing new and keeps what it holds (metal's
    // `cordoned`, and every host state that is not `in_service`).
    [[nodiscard]] auto cordon(std::uint64_t server, Time now) -> std::expected<void, Error> {
        return server_decision(Decision::Kind::cordon, server, now);
    }
    [[nodiscard]] auto uncordon(std::uint64_t server, Time now) -> std::expected<void, Error> {
        return server_decision(Decision::Kind::uncordon, server, now);
    }
    // A server declared lost is back, with nothing left on it: it may take
    // placements again (a host reprovisioned and handed back by metal).
    // Refused while any replica or reservation still names it.
    [[nodiscard]] auto server_returned(std::uint64_t server, Time now)
        -> std::expected<void, Error> {
        if (!drained(server)) {
            return std::unexpected(Error::pending);
        }
        return server_decision(Decision::Kind::server_returned, server, now);
    }
    // Whether a server decision of this kind is proposed and not yet
    // committed or abandoned: repeated asks do not propose again.
    [[nodiscard]] auto server_decision_pending(Decision::Kind kind, std::uint64_t server) const
        -> bool {
        return _proposed_server.contains({kind, server});
    }

    // Requirement 22.6: a host fault loses every placement on the host,
    // which is its one khold node (bare metal, board or service VM). A
    // service VM restart is only a node restart and needs nothing here.
    [[nodiscard]] auto declare_host_lost(std::uint64_t host, Time now)
        -> std::expected<void, Error> {
        const auto server = _inventory->on_host(host);
        if (!server) {
            return std::unexpected(Error::unknown_server);
        }
        return declare_lost(*server, now);
    }

    // Requirement 10.5: moves one replica of a group to a server placement
    // picks, at the next tick() that has room for it.
    [[nodiscard]] auto move_replica(std::uint64_t volume, std::size_t group, std::uint64_t server)
        -> std::expected<void, Error> {
        const auto* rec = this->volume(volume);
        if (rec == nullptr) {
            return std::unexpected(Error::unknown_volume);
        }
        if (group >= rec->layout.groups.size() ||
            std::ranges::find(rec->layout.groups[group].members, server,
                              &proto::LayoutMember::server_id) ==
                rec->layout.groups[group].members.end()) {
            return std::unexpected(Error::unknown_member);
        }
        _requested.insert({rec->layout.groups[group].group_id, server});
        return {};
    }

    // ---- the host's side -----------------------------------------------

    // `d` is committed: act on it.
    auto committed(const Decision& d, Time now) -> void {
        if (is_server_decision(d.kind)) {
            _proposed_server.erase({d.kind, d.server_id});
        }
        _proposed.erase(d.volume_id);
        _pending_change.erase(d.volume_id);
        switch (d.kind) {
            case Decision::Kind::layout:
                apply_layout(d, now);
                return;
            case Decision::Kind::delete_volume:
                apply_delete(d);
                return;
            case Decision::Kind::erase_lineage:
                if (!std::ranges::binary_search(_erased, d.lineage_id)) {
                    _erased.insert(std::ranges::upper_bound(_erased, d.lineage_id), d.lineage_id);
                    _transport->destroy_lineage_key(d.lineage_id);
                }
                return;
            case Decision::Kind::drain:
                _draining.insert(d.server_id);
                refresh_accepts(d.server_id);
                return;
            case Decision::Kind::undrain:
                _draining.erase(d.server_id);
                refresh_accepts(d.server_id);
                return;
            case Decision::Kind::server_lost:
                _lost.insert(d.server_id);
                refresh_accepts(d.server_id);
                return;
            case Decision::Kind::migration:
                apply_migration(d, now);
                return;
            case Decision::Kind::cordon:
                _cordoned.insert(d.server_id);
                refresh_accepts(d.server_id);
                return;
            case Decision::Kind::uncordon:
                _cordoned.erase(d.server_id);
                refresh_accepts(d.server_id);
                return;
            case Decision::Kind::server_returned:
                _lost.erase(d.server_id);
                for (auto it = _failed.begin(); it != _failed.end();) {
                    it = it->second == d.server_id ? _failed.erase(it) : std::next(it);
                }
                refresh_accepts(d.server_id);
                return;
        }
    }

    // A proposal the host could not commit (it lost leadership, say): the
    // controller forgets it, as a new leader would never have seen it.
    auto abandoned(const Decision& d) -> void {
        if (d.kind == Decision::Kind::migration) {
            _proposed_migrations.erase(d.migration_id);
            _proposed_migration_ends.erase(d.migration_id);
            return;
        }
        if (is_server_decision(d.kind)) {
            _proposed_server.erase({d.kind, d.server_id});
            return;
        }
        _proposed.erase(d.volume_id);
        if (const auto it = _pending_change.find(d.volume_id); it != _pending_change.end()) {
            _inventory->release(it->second.reserved);
            _inventory->reserve(it->second.released);
            for (const auto& r : it->second.retiring) {
                _inventory->release_column(r.member.server_id, r.member.drive, r.column);
            }
            _pending_change.erase(it);
        }
        if (d.kind == Decision::Kind::layout && d.layout && d.layout->epoch == 1) {
            if (const auto it = _pending_new.find(d.volume_id); it != _pending_new.end()) {
                _inventory->release(it->second);
                _pending_new.erase(it);
            }
        }
    }

    auto on_report(const proto::Report& report, Time now) -> void {
        _heard[report.server_id] = now;
        if (const auto* s = std::get_if<proto::GroupStatus>(&report.body)) {
            for (const auto& e : s->entries) {
                const std::pair key{e.group_id, report.server_id};
                auto& applied = _applied[key];
                applied = std::max(applied, e.epoch);
                _status[key] = {e.epoch, e.state, e.lagging != 0};
                if (e.state == proto::GroupMemberState::store_failed) {
                    _failed.insert(key);
                }
                // The last group to commit the epoch lets everyone else
                // have the layout now, not at the next tick.
                if (const auto it = _volumes.find(e.volume_id); it != _volumes.end()) {
                    publish_outer(it->second);
                }
            }
        } else if (const auto* f = std::get_if<proto::GroupFault>(&report.body)) {
            const std::pair key{f->group_id, f->suspect};
            switch (f->kind) {
                case proto::GroupFaultKind::lagging:
                    _lagging_since.try_emplace(key, now);
                    break;
                case proto::GroupFaultKind::caught_up:
                    _lagging_since.erase(key);
                    break;
                case proto::GroupFaultKind::media_error:
                case proto::GroupFaultKind::checksum_unrepairable:
                    _failed.insert(key);
                    break;
                case proto::GroupFaultKind::fail_slow:
                case proto::GroupFaultKind::no_space:
                    break;  // the leader holds it lagging or answers no_space
            }
        } else if (const auto* a = std::get_if<proto::AttachmentStatus>(&report.body)) {
            if (a->state == proto::AttachmentState::mirroring) {
                note_mirroring(report.server_id, *a);
            }
        } else if (const auto* c = std::get_if<proto::Capacity>(&report.body)) {
            const auto* known = _inventory->server(report.server_id);
            if (known == nullptr) {
                return;  // the inventory adds servers; reports only refresh them
            }
            auto s = *known;
            s.link_mbps = c->link_mbps;
            s.drives.clear();
            for (const auto& d : c->drives) {
                s.drives.push_back({.index = d.drive,
                                    .capacity_bytes = d.capacity_bytes,
                                    .used_bytes = d.allocated_bytes,
                                    .read_iops = d.read_iops,
                                    .write_iops = d.write_iops,
                                    .failed = d.state == proto::DriveState::failed});
            }
            (void)_inventory->set_server(std::move(s));  // same host as before
            refresh_accepts(report.server_id);
        }
    }

    // Resends each volume's layout to members that have not reported it
    // applied, and to attachment servers while any group lags.
    auto tick(Time now) -> void {
        if (!_started) {
            _started = now;
        }
        finish_retiring();
        schedule(now);
        drive_migrations(now);
        for (auto& [id, rec] : _volumes) {
            if (complete(rec, rec.layout.epoch)) {
                publish_outer(rec);
                continue;
            }
            auto& last = _published[id];
            if (now - last >= _options.retry) {
                publish(rec, now);
            }
        }
    }

    // ---- queries -------------------------------------------------------

    [[nodiscard]] auto volume(std::uint64_t id) const -> const VolumeRecord* {
        const auto it = _volumes.find(id);
        return it == _volumes.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto last_placement_error() const -> std::optional<PlacementError> {
        return _last_placement_error;
    }
    // Every group of the volume has committed the layout that granted the
    // attachment (Requirement 6.5).
    [[nodiscard]] auto attached(std::uint64_t volume, std::uint64_t attachment_id) const -> bool {
        const auto* rec = this->volume(volume);
        if (rec == nullptr) {
            return false;
        }
        const auto it = rec->attached_at.find(attachment_id);
        return it != rec->attached_at.end() && complete(*rec, it->second);
    }
    // Every group of the volume has committed a layout without the
    // generation (Requirement 6.7).
    [[nodiscard]] auto generation_fenced(std::uint64_t volume, std::uint32_t generation) const
        -> bool {
        const auto* rec = this->volume(volume);
        if (rec == nullptr) {
            return true;
        }
        const auto it = rec->retired.find(generation);
        return it != rec->retired.end() && complete(*rec, it->second);
    }
    [[nodiscard]] auto key_allowed(std::uint64_t server, std::uint64_t volume,
                                   std::uint64_t attachment_id, std::uint32_t generation) const
        -> bool {
        const auto* rec = this->volume(volume);
        if (rec == nullptr) {
            return false;
        }
        return std::ranges::any_of(rec->layout.attachments, [&](const auto& a) {
            return a.attachment_id == attachment_id && a.server_id == server &&
                   a.generation == generation;
        });
    }
    // Requirement 10.6: no replica on the server, in a layout or leaving.
    [[nodiscard]] auto drained(std::uint64_t server) const -> bool {
        return std::ranges::none_of(_volumes, [&](const auto& kv) {
            const auto& rec = kv.second;
            return is_member(rec, server) ||
                   std::ranges::any_of(rec.retiring, [&](const Retiring& r) {
                       return r.member.server_id == server;
                   });
        });
    }
    [[nodiscard]] auto draining(std::uint64_t server) const -> bool {
        return _draining.contains(server);
    }
    [[nodiscard]] auto cordoned(std::uint64_t server) const -> bool {
        return _cordoned.contains(server);
    }
    [[nodiscard]] auto server_health(std::uint64_t server, Time now) const -> ServerHealth {
        if (_lost.contains(server)) {
            return ServerHealth::lost;
        }
        if (_draining.contains(server)) {
            return ServerHealth::draining;
        }
        if (_cordoned.contains(server)) {
            return ServerHealth::cordoned;
        }
        const auto it = _heard.find(server);
        const auto since = it != _heard.end() ? it->second : _started.value_or(now);
        return now - since >= _options.silent_after ? ServerHealth::unreachable_from_controller
                                                    : ServerHealth::ok;
    }
    // What the groups' reports say about a volume now (the EC2 module's
    // volume states and status checks, task 21). Nothing for an unknown
    // volume.
    struct VolumeHealth {
        std::size_t members{0};   // (group, member) pairs in the layout
        std::size_t reported{0};  // of them, applied the current epoch
        std::size_t groups{0};
        std::size_t led{0};               // groups with a member reporting leader at the epoch
        std::size_t min_in_sync_data{0};  // in-sync data replicas in the worst group
        std::size_t data_replicas{0};     // data replicas per group (the class)
    };
    [[nodiscard]] auto volume_health(std::uint64_t volume) const -> std::optional<VolumeHealth> {
        const auto* rec = this->volume(volume);
        if (rec == nullptr) {
            return std::nullopt;
        }
        VolumeHealth h;
        h.groups = rec->layout.groups.size();
        std::optional<std::size_t> worst;
        for (const auto& g : rec->layout.groups) {
            bool led = false;
            std::size_t data = 0;
            for (const auto& m : g.members) {
                ++h.members;
                data += m.kind == proto::MemberKind::data ? 1 : 0;
                const auto it = _status.find({g.group_id, m.server_id});
                if (it == _status.end() || it->second.epoch < rec->layout.epoch) {
                    continue;
                }
                ++h.reported;
                led = led || it->second.state == proto::GroupMemberState::leader;
            }
            h.data_replicas = std::max(h.data_replicas, data);
            h.led += led ? 1 : 0;
            const auto in_sync = in_sync_data(g);
            worst = worst ? std::min(*worst, in_sync) : in_sync;
        }
        h.min_in_sync_data = worst.value_or(0);
        return h;
    }

    // Rebuilds under way: replicas leaving for replacements not yet in sync.
    [[nodiscard]] auto rebuilding() const -> std::size_t {
        std::size_t n = 0;
        for (const auto& [_, rec] : _volumes) {
            n += rec.retiring.size();
        }
        return n;
    }
    // Requirement 10.5-10.6: what a drain of `server` has left to move,
    // and which replicas cannot move: no server that accepts can take
    // them (the drain would leave the group below its replica count; a
    // drain asked by metal is then refused), or there is no other in-sync
    // data copy to rebuild from yet (a repair elsewhere comes first).
    // Rebuild limits per server are ignored here: they only make a move
    // wait its turn.
    [[nodiscard]] auto drain_progress(std::uint64_t server) const -> DrainProgress {
        DrainProgress out;
        for (const auto& [id, rec] : _volumes) {
            const auto column = column_bytes(rec.layout.capacity_blocks, rec.layout);
            for (std::size_t gi = 0; gi < rec.layout.groups.size(); ++gi) {
                const auto& g = rec.layout.groups[gi];
                DrainReplica r{.volume_id = id,
                               .group = static_cast<std::uint16_t>(gi),
                               .group_id = g.group_id,
                               .kind = proto::MemberKind::data,
                               .moving = false,
                               .stuck = std::nullopt};
                const auto mit =
                    std::ranges::find(g.members, server, &proto::LayoutMember::server_id);
                if (mit == g.members.end()) {
                    // Left the layout, its replacement still rebuilding.
                    if (std::ranges::any_of(rec.retiring, [&](const Retiring& x) {
                            return x.group == gi && x.member.server_id == server;
                        })) {
                        r.moving = true;
                        out.replicas.push_back(r);
                    }
                    continue;
                }
                r.kind = mit->kind == proto::MemberKind::witness ? proto::MemberKind::witness
                                                                 : proto::MemberKind::data;
                std::vector<std::uint64_t> keep;
                bool source = false;
                for (const auto& o : g.members) {
                    if (o.server_id == server) {
                        continue;
                    }
                    keep.push_back(o.server_id);
                    source = source || (o.kind != proto::MemberKind::witness &&
                                        in_sync(g.group_id, o.server_id));
                }
                if (!_inventory->place_member(keep, r.kind, column, {server})) {
                    r.stuck = StuckReason::no_target;
                } else if (!source) {
                    r.stuck = StuckReason::no_source;
                }
                out.replicas.push_back(r);
            }
        }
        return out;
    }

    // Requirement 12.3 of metal-host-lifecycle, for khold: may `server` be
    // absent for one reboot with what it holds kept? Each group it is a
    // voter of must keep a majority of its voters and an in-sync data copy
    // among the others. `wait` when the only shortfall is a member that is
    // catching up or a rebuild in the group; `refused` otherwise.
    [[nodiscard]] auto absence(std::uint64_t server) const -> AbsenceCheck {
        AbsenceCheck out;
        for (const auto& [id, rec] : _volumes) {
            for (std::size_t gi = 0; gi < rec.layout.groups.size(); ++gi) {
                const auto& g = rec.layout.groups[gi];
                const auto mit =
                    std::ranges::find(g.members, server, &proto::LayoutMember::server_id);
                if (mit == g.members.end() || mit->kind == proto::MemberKind::learner) {
                    continue;
                }
                std::size_t voters = 0;
                std::size_t up = 0;
                std::size_t data = 0;
                bool recovering = std::ranges::any_of(
                    rec.retiring, [&](const Retiring& r) { return r.group == gi; });
                for (const auto& o : g.members) {
                    if (o.kind == proto::MemberKind::learner) {
                        recovering = true;  // a replica on its way in
                        continue;
                    }
                    ++voters;
                    if (o.server_id == server) {
                        continue;
                    }
                    if (in_sync(g.group_id, o.server_id)) {
                        ++up;
                        data += o.kind == proto::MemberKind::witness ? 0 : 1;
                    } else if (!_failed.contains({g.group_id, o.server_id}) &&
                               !_lost.contains(o.server_id)) {
                        recovering = true;  // lagging, or not reported yet
                    }
                }
                if (up * 2 > voters && data > 0) {
                    continue;
                }
                const auto v = recovering ? AbsenceVerdict::wait : AbsenceVerdict::refused;
                out.blocking.push_back({id, static_cast<std::uint16_t>(gi), g.group_id, v});
                if (v == AbsenceVerdict::refused || out.verdict == AbsenceVerdict::ok) {
                    out.verdict = v;
                }
            }
        }
        return out;
    }

    // Why the last tick() moved each member it moved, by (group, server).
    [[nodiscard]] auto last_moves() const
        -> const std::map<std::pair<std::uint64_t, std::uint64_t>, MoveReason>& {
        return _last_moves;
    }
    [[nodiscard]] auto lineage_erased(std::uint64_t lineage) const -> bool {
        return std::ranges::binary_search(_erased, lineage);
    }
    // The layout `server` gets for `volume` now.
    [[nodiscard]] auto layout_for(const VolumeRecord& rec, std::uint64_t server) const
        -> proto::VolumeLayout {
        auto l = rec.layout;
        l.server_id = server;
        return l;
    }

    // ---- export and restore (Requirement 18.1) ---------------------------

    [[nodiscard]] auto export_state() const -> ControllerState {
        ControllerState s;
        for (const auto& [_, rec] : _volumes) {
            s.volumes.push_back(rec);
        }
        s.erased = _erased;
        s.draining.assign(_draining.begin(), _draining.end());
        s.lost.assign(_lost.begin(), _lost.end());
        for (const auto& [_, m] : _migrations) {
            s.migrations.push_back(m);
        }
        s.cordoned.assign(_cordoned.begin(), _cordoned.end());
        return s;
    }

    // Rebuilds from committed state, reserving what it holds. Reports and
    // publication times start over: tick() resends every layout that no
    // member has reported applied since.
    auto restore(const ControllerState& s) -> void {
        for (const auto& [_, rec] : _volumes) {
            release_all(rec);
        }
        for (const auto& [_, p] : _pending_new) {
            _inventory->release(p);
        }
        for (const auto& [_, c] : _pending_change) {
            _inventory->release(c.reserved);
            _inventory->reserve(c.released);
            for (const auto& r : c.retiring) {
                _inventory->release_column(r.member.server_id, r.member.drive, r.column);
            }
        }
        _volumes.clear();
        _pending_new.clear();
        _pending_change.clear();
        _proposed.clear();
        _published.clear();
        _outer_sent.clear();
        _requested.clear();
        _migrations.clear();
        _proposed_migrations.clear();
        _proposed_migration_ends.clear();
        _hold_ready.clear();
        _mirroring.clear();
        for (const auto& m : s.migrations) {
            _migrations[m.id] = m;
        }
        for (const auto& rec : s.volumes) {
            _volumes[rec.layout.volume_id] = rec;
            reserve_all(rec);
        }
        _erased = s.erased;
        std::set<std::uint64_t> touched = _draining;
        touched.insert(_lost.begin(), _lost.end());
        touched.insert(_cordoned.begin(), _cordoned.end());
        _draining = {s.draining.begin(), s.draining.end()};
        _lost = {s.lost.begin(), s.lost.end()};
        _cordoned = {s.cordoned.begin(), s.cordoned.end()};
        touched.insert(_draining.begin(), _draining.end());
        touched.insert(_lost.begin(), _lost.end());
        touched.insert(_cordoned.begin(), _cordoned.end());
        _proposed_server.clear();
        for (const auto id : touched) {
            refresh_accepts(id);
        }
    }

    // A stripe group's ID: unique per volume and group index (G <= 64).
    [[nodiscard]] static constexpr auto group_id_of(std::uint64_t volume, std::size_t g)
        -> std::uint64_t {
        return (volume << 6U) | static_cast<std::uint64_t>(g);
    }

private:
    struct ColumnHold {
        MemberPlacement member;
        std::uint64_t column{0};
    };
    // What a proposed change did to the inventory, undone if abandoned.
    struct PendingChange {
        Placement released;
        Placement reserved;
        std::vector<ColumnHold> retiring;
    };
    struct MemberStatus {
        std::uint64_t epoch{0};
        proto::GroupMemberState state{proto::GroupMemberState::follower};
        bool lagging{false};
    };
    using MemberKey = std::pair<std::uint64_t, std::uint64_t>;  // (group, server)

    [[nodiscard]] auto server_decision(Decision::Kind kind, std::uint64_t server, Time now)
        -> std::expected<void, Error> {
        (void)now;
        if (server == 0 || _inventory->server(server) == nullptr) {
            return std::unexpected(Error::unknown_server);
        }
        if (!_proposed_server.insert({kind, server}).second) {
            return {};  // already proposed: asking again changes nothing
        }
        Decision d;
        d.kind = kind;
        d.server_id = server;
        _transport->propose(d);
        return {};
    }

    [[nodiscard]] static constexpr auto is_server_decision(Decision::Kind k) noexcept -> bool {
        using K = Decision::Kind;
        return k == K::drain || k == K::undrain || k == K::server_lost || k == K::cordon ||
               k == K::uncordon || k == K::server_returned;
    }

    auto refresh_accepts(std::uint64_t server) -> void {
        const auto* known = _inventory->server(server);
        if (known == nullptr) {
            return;
        }
        const bool accepts =
            !_draining.contains(server) && !_lost.contains(server) && !_cordoned.contains(server);
        if (known->accepts != accepts) {
            auto s = *known;
            s.accepts = accepts;
            (void)_inventory->set_server(std::move(s));  // same host as before
        }
    }

    auto forget(const MemberKey& key) -> void {
        _failed.erase(key);
        _lagging_since.erase(key);
        _requested.erase(key);
        _status.erase(key);
    }

    [[nodiscard]] static auto is_member(const proto::VolumeLayout& l, std::uint64_t group,
                                        std::uint64_t server) -> bool {
        return std::ranges::any_of(l.groups, [&](const auto& g) {
            return g.group_id == group &&
                   std::ranges::find(g.members, server, &proto::LayoutMember::server_id) !=
                       g.members.end();
        });
    }

    auto reserve_all(const VolumeRecord& rec) -> void {
        _inventory->reserve(placement_of(rec));
        const auto column = column_bytes(rec.layout.capacity_blocks, rec.layout);
        for (const auto& r : rec.retiring) {
            if (r.member.kind != proto::MemberKind::witness) {
                _inventory->reserve_column(r.member.server_id, r.member.drive, column);
            }
        }
    }
    auto release_all(const VolumeRecord& rec) -> void {
        _inventory->release(placement_of(rec));
        const auto column = column_bytes(rec.layout.capacity_blocks, rec.layout);
        for (const auto& r : rec.retiring) {
            if (r.member.kind != proto::MemberKind::witness) {
                _inventory->release_column(r.member.server_id, r.member.drive, column);
            }
        }
    }

    // In sync as the member's own status says, with no fault against it.
    [[nodiscard]] auto in_sync(std::uint64_t group, std::uint64_t server) const -> bool {
        const MemberKey key{group, server};
        const auto it = _status.find(key);
        if (it == _status.end() || it->second.lagging || _failed.contains(key) ||
            _lagging_since.contains(key) || _lost.contains(server)) {
            return false;
        }
        return it->second.state == proto::GroupMemberState::leader ||
               it->second.state == proto::GroupMemberState::follower;
    }

    [[nodiscard]] auto in_sync_data(const proto::StripeGroup& g) const -> std::size_t {
        return static_cast<std::size_t>(std::ranges::count_if(g.members, [&](const auto& m) {
            return m.kind != proto::MemberKind::witness && in_sync(g.group_id, m.server_id);
        }));
    }

    // A replica leaves the reservations once every member of its group,
    // its replacement among them, reports itself in sync at or past the
    // layout that replaced it (a replacement that was itself replaced
    // hands the wait on to the next one).
    auto finish_retiring() -> void {
        for (auto& [_, rec] : _volumes) {
            const auto column = column_bytes(rec.layout.capacity_blocks, rec.layout);
            std::erase_if(rec.retiring, [&](const Retiring& r) {
                if (r.group >= rec.layout.groups.size()) {
                    return false;
                }
                const auto& g = rec.layout.groups[r.group];
                const bool done = std::ranges::all_of(g.members, [&](const auto& m) {
                    const auto it = _status.find({g.group_id, m.server_id});
                    return it != _status.end() && it->second.epoch >= r.epoch &&
                           in_sync(g.group_id, m.server_id);
                });
                if (done && r.member.kind != proto::MemberKind::witness) {
                    _inventory->release_column(r.member.server_id, r.member.drive, column);
                }
                return done;
            });
        }
    }

    [[nodiscard]] auto move_reason(
        const VolumeRecord& rec, const proto::StripeGroup& g, const proto::LayoutMember& m,
        Time now, bool busy, std::set<std::pair<std::uint64_t, std::uint8_t>>& full_taken) const
        -> std::optional<MoveReason> {
        const MemberKey key{g.group_id, m.server_id};
        const bool data = m.kind != proto::MemberKind::witness;
        const auto* server = _inventory->server(m.server_id);
        const StorageDrive* drive = nullptr;
        if (server != nullptr && data) {
            const auto it = std::ranges::find(server->drives, m.drive, &StorageDrive::index);
            drive = it == server->drives.end() ? nullptr : &*it;
        }
        if (_failed.contains(key) || (drive != nullptr && drive->failed)) {
            return MoveReason::store_failed;
        }
        if (_lost.contains(m.server_id)) {
            return MoveReason::server_lost;
        }
        if (const auto it = _lagging_since.find(key);
            it != _lagging_since.end() &&
            now - it->second >= Time{std::uint64_t{rec.layout.timings.resync_window_s} * 1000}) {
            return MoveReason::lagging;
        }
        if (busy) {
            return std::nullopt;  // one discretionary move per group at a time
        }
        if (_draining.contains(m.server_id)) {
            return MoveReason::drain;
        }
        if (_requested.contains(key)) {
            return MoveReason::requested;
        }
        if (drive != nullptr &&
            drive_state(*drive, _inventory->pool()) == proto::DriveState::full &&
            full_taken.insert({m.server_id, m.drive}).second) {
            return MoveReason::drive_full;  // one group at a time off a full drive
        }
        return std::nullopt;
    }

    // Requirement 10.3: picks this tick's replacements, fewest in-sync
    // data replicas first, within each server's rebuild allowance, and
    // proposes one layout per volume that carries them.
    auto schedule(Time now) -> void {
        _last_moves.clear();
        std::map<std::uint64_t, std::size_t> load;
        std::set<std::pair<std::uint64_t, std::uint8_t>> full_taken;
        for (const auto& [_, rec] : _volumes) {
            for (const auto& r : rec.retiring) {
                ++load[r.replacement];
                ++load[r.source];
                full_taken.insert({r.member.server_id, r.member.drive});
            }
        }
        struct Candidate {
            std::size_t in_sync{0};
            std::uint64_t volume{0};
            std::size_t group{0};
            std::uint64_t server{0};
            MoveReason why{MoveReason::requested};
        };
        std::vector<Candidate> candidates;
        for (const auto& [id, rec] : _volumes) {
            if (_proposed.contains(id)) {
                continue;
            }
            for (std::size_t gi = 0; gi < rec.layout.groups.size(); ++gi) {
                const auto& g = rec.layout.groups[gi];
                const bool busy = std::ranges::any_of(
                    rec.retiring, [&](const Retiring& r) { return r.group == gi; });
                for (const auto& m : g.members) {
                    if (const auto why = move_reason(rec, g, m, now, busy, full_taken)) {
                        candidates.push_back({in_sync_data(g), id, gi, m.server_id, *why});
                    }
                }
            }
        }
        std::ranges::sort(candidates, [](const Candidate& a, const Candidate& b) {
            return std::tie(a.in_sync, a.volume, a.group, a.server) <
                   std::tie(b.in_sync, b.volume, b.group, b.server);
        });

        struct Work {
            VolumeRecord next;
            std::set<std::size_t> touched;
            std::vector<Retiring> retiring;
            std::vector<ColumnHold> holds;  // targets reserved while choosing
        };
        std::map<std::uint64_t, Work> work;
        for (const auto& c : candidates) {
            const auto& rec = _volumes.at(c.volume);
            auto [wit, fresh] = work.try_emplace(c.volume);
            auto& w = wit->second;
            if (fresh) {
                w.next = rec;
                ++w.next.layout.epoch;
            }
            if (w.touched.contains(c.group)) {
                continue;
            }
            auto& g = w.next.layout.groups[c.group];
            const auto mit =
                std::ranges::find(g.members, c.server, &proto::LayoutMember::server_id);
            const auto m = *mit;
            // The source: the preferred leader when it is in sync and
            // stays, else the first in-sync data replica that stays.
            std::optional<std::uint64_t> source;
            const auto leader = w.next.leaders[c.group];
            if (leader != c.server && in_sync(g.group_id, leader)) {
                source = leader;
            } else {
                for (const auto& o : g.members) {
                    if (o.server_id != c.server && o.kind != proto::MemberKind::witness &&
                        in_sync(g.group_id, o.server_id)) {
                        source = o.server_id;
                        break;
                    }
                }
            }
            if (!source || load[*source] >= _options.max_rebuilds_per_server) {
                continue;  // nothing to rebuild from (9.8), or the source is busy
            }
            std::set<std::uint64_t> exclude{c.server};
            for (const auto& [server, n] : load) {
                if (n >= _options.max_rebuilds_per_server) {
                    exclude.insert(server);
                }
            }
            std::vector<std::uint64_t> keep;
            for (const auto& o : g.members) {
                if (o.server_id != c.server) {
                    keep.push_back(o.server_id);
                }
            }
            const auto column = column_bytes(rec.layout.capacity_blocks, rec.layout);
            const auto kind = m.kind == proto::MemberKind::witness ? proto::MemberKind::witness
                                                                   : proto::MemberKind::data;
            const auto target = _inventory->place_member(keep, kind, column, exclude);
            if (!target) {
                continue;
            }
            if (kind == proto::MemberKind::data) {
                _inventory->reserve_column(target->server_id, target->drive, column);
                w.holds.push_back({*target, column});
            }
            const auto* ts = _inventory->server(target->server_id);
            g.members.erase(mit);
            g.members.push_back({target->server_id, ts->endpoint, ts->port, m.kind, target->drive});
            std::ranges::sort(g.members, {}, &proto::LayoutMember::server_id);
            if (leader == c.server) {
                w.next.leaders[c.group] = *source;
            }
            w.retiring.push_back({static_cast<std::uint16_t>(c.group),
                                  {m.server_id, kind, m.drive},
                                  target->server_id,
                                  *source,
                                  w.next.layout.epoch});
            w.touched.insert(c.group);
            ++load[*source];
            ++load[target->server_id];
            _last_moves[{g.group_id, c.server}] = c.why;
        }

        for (auto& [id, w] : work) {
            if (w.retiring.empty()) {
                continue;
            }
            const auto& rec = _volumes.at(id);
            for (const auto& h : w.holds) {
                _inventory->release_column(h.member.server_id, h.member.drive, h.column);
            }
            PendingChange change;
            change.released = placement_of(rec);
            w.next.retiring.clear();
            change.reserved = placement_of(w.next);
            _inventory->release(change.released);
            _inventory->reserve(change.reserved);
            const auto column = column_bytes(rec.layout.capacity_blocks, rec.layout);
            for (const auto& r : w.retiring) {
                if (r.member.kind != proto::MemberKind::witness) {
                    _inventory->reserve_column(r.member.server_id, r.member.drive, column);
                    change.retiring.push_back({r.member, column});
                }
            }
            _pending_change[id] = std::move(change);
            auto d = layout_decision(rec, std::move(w.next.layout));
            d.leaders = w.next.leaders;
            d.retiring = std::move(w.retiring);
            propose(d, now);
        }
    }

    [[nodiscard]] auto settled(std::uint64_t volume) -> std::expected<VolumeRecord*, Error> {
        const auto it = _volumes.find(volume);
        if (it == _volumes.end()) {
            return std::unexpected(_pending_new.contains(volume) ? Error::pending
                                                                 : Error::unknown_volume);
        }
        if (_proposed.contains(volume)) {
            return std::unexpected(Error::pending);  // one decision at a time per volume
        }
        return &it->second;
    }

    [[nodiscard]] static auto next_layout(const VolumeRecord& rec) -> proto::VolumeLayout {
        auto l = rec.layout;
        ++l.epoch;
        return l;
    }

    [[nodiscard]] static auto layout_decision(const VolumeRecord& rec, proto::VolumeLayout next)
        -> Decision {
        Decision d;
        d.kind = Decision::Kind::layout;
        d.volume_id = rec.layout.volume_id;
        d.lineage_id = rec.layout.lineage_id;
        d.leaders = rec.leaders;
        d.layout = std::move(next);
        return d;
    }

    auto propose(const Decision& d, Time now) -> void {
        (void)now;
        _proposed.insert(d.volume_id);
        _transport->propose(d);
    }

    [[nodiscard]] static auto column_bytes(std::uint64_t capacity_blocks,
                                           const proto::VolumeLayout& l) -> std::uint64_t {
        const auto width = std::max<std::uint64_t>(l.groups.size(), 1);
        return ((capacity_blocks * l.block_size) + width - 1) / width;
    }

    // What a committed volume holds in the inventory.
    [[nodiscard]] static auto placement_of(const VolumeRecord& rec) -> Placement {
        const auto& l = rec.layout;
        Placement p;
        p.width = static_cast<std::uint16_t>(l.groups.size());
        p.column_bytes = column_bytes(l.capacity_blocks, l);
        p.group_iops = (l.qos.iops + p.width - 1) / std::max<std::uint16_t>(p.width, 1);
        p.group_mibs = (l.qos.mib_per_s + p.width - 1) / std::max<std::uint16_t>(p.width, 1);
        for (std::size_t g = 0; g < l.groups.size(); ++g) {
            GroupPlacement gp;
            const auto leader = g < rec.leaders.size() ? rec.leaders[g] : 0;
            for (const auto& m : l.groups[g].members) {
                if (m.kind == proto::MemberKind::data && m.server_id == leader) {
                    gp.members.insert(gp.members.begin(), {m.server_id, m.kind, m.drive});
                } else if (m.kind != proto::MemberKind::witness) {
                    gp.members.push_back({m.server_id, proto::MemberKind::data, m.drive});
                } else {
                    gp.members.push_back({m.server_id, m.kind, m.drive});
                }
            }
            p.groups.push_back(std::move(gp));
        }
        return p;
    }

    [[nodiscard]] auto fits(const Placement& p) const -> bool {
        std::map<std::pair<std::uint64_t, std::uint8_t>, std::uint64_t> want;
        for (const auto& g : p.groups) {
            for (const auto& m : g.members) {
                if (m.kind == proto::MemberKind::data) {
                    want[{m.server_id, m.drive}] += p.column_bytes;
                }
            }
        }
        for (const auto& [key, bytes] : want) {
            const auto* s = _inventory->server(key.first);
            if (s == nullptr) {
                return false;
            }
            const auto d = std::ranges::find(s->drives, key.second, &StorageDrive::index);
            if (d == s->drives.end()) {
                return false;
            }
            const auto limit =
                static_cast<double>(d->capacity_bytes) * _inventory->pool().overcommit_ratio;
            if (static_cast<double>(_inventory->reserved_bytes(key.first, key.second) + bytes) >
                limit) {
                return false;
            }
        }
        return true;
    }

    auto apply_layout(const Decision& d, Time now) -> void {
        if (!d.layout) {
            return;
        }
        const auto id = d.volume_id;
        auto it = _volumes.find(id);
        if (it == _volumes.end()) {
            _pending_new.erase(id);
            it = _volumes.emplace(id, VolumeRecord{}).first;
            it->second.leaders = d.leaders;
        }
        auto& rec = it->second;
        const auto& next = *d.layout;
        if (next.epoch <= rec.layout.epoch) {
            return;  // replayed
        }
        // Generations that left at this epoch are retired; new ones are
        // granted at it.
        for (const auto& a : rec.layout.attachments) {
            if (std::ranges::find(next.attachments, a.attachment_id,
                                  &proto::VolumeAttachment::attachment_id) ==
                next.attachments.end()) {
                rec.retired[a.generation] = next.epoch;
                rec.attached_at.erase(a.attachment_id);
            }
        }
        for (const auto& a : next.attachments) {
            if (!rec.attached_at.contains(a.attachment_id)) {
                rec.attached_at[a.attachment_id] = next.epoch;
                rec.next_generation = std::max(rec.next_generation, a.generation + 1);
            }
        }
        // Members that left: their fault state goes with them.
        for (const auto& g : rec.layout.groups) {
            for (const auto& m : g.members) {
                if (!is_member(next, g.group_id, m.server_id)) {
                    forget({g.group_id, m.server_id});
                }
            }
        }
        if (d.leaders.size() == next.groups.size()) {
            rec.leaders = d.leaders;
        }
        for (const auto& r : d.retiring) {
            rec.retiring.push_back(r);
        }
        rec.layout = next;
        if (d.grant) {
            _transport->send_volume_key(*d.grant);
        }
        publish(rec, now);
    }

    auto apply_delete(const Decision& d) -> void {
        const auto it = _volumes.find(d.volume_id);
        if (it == _volumes.end()) {
            return;
        }
        for (const auto server : recipients(it->second)) {
            _transport->send_volume_deleted(server, d.volume_id);
        }
        release_all(it->second);
        const auto lineage = it->second.layout.lineage_id;
        _volumes.erase(it);
        _published.erase(d.volume_id);
        _outer_sent.erase(d.volume_id);
        const bool last = std::ranges::none_of(
            _volumes, [&](const auto& kv) { return kv.second.layout.lineage_id == lineage; });
        if (last && !d.keep_lineage && !std::ranges::binary_search(_erased, lineage)) {
            Decision e;
            e.kind = Decision::Kind::erase_lineage;
            e.lineage_id = lineage;
            _transport->propose(e);
        }
    }

    // Members by group order, then gateways and attachment servers, then
    // the servers of the attachments of a migration the volume is a khold
    // end of (a layout that drops them at cut-over or a stop must still
    // reach them); each once.
    [[nodiscard]] auto recipients(const VolumeRecord& rec) const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        auto add = [&](std::uint64_t s) {
            if (std::ranges::find(out, s) == out.end()) {
                out.push_back(s);
            }
        };
        for (const auto& g : rec.layout.groups) {
            for (const auto& m : g.members) {
                add(m.server_id);
            }
        }
        for (const auto& gw : rec.layout.gateways) {
            add(gw.server_id);
        }
        for (const auto& a : rec.layout.attachments) {
            add(a.server_id);
        }
        for (const auto& [id, m] : _migrations) {
            if (is_khold_end(m, rec.layout.volume_id)) {
                for (const auto& a : m.attachments) {
                    add(a.server_id);
                }
            }
        }
        return out;
    }

    // Members first, then everyone else (gateways and attachment servers)
    // once every group has committed the epoch, as hold's master does. A
    // compute server's helm that got a layout its groups have not applied
    // would have its guests sent `stale_epoch` by every member until they
    // did: a leader cut off from the controller (design "Failure cases",
    // `controller_link_cut`) would stall the volume over a QoS change. In
    // this order a fence also reaches every group before the attachment
    // that replaces it is told.
    auto publish(const VolumeRecord& rec, Time now) -> void {
        _published[rec.layout.volume_id] = now;
        for (const auto server : recipients(rec)) {
            if (is_member(rec, server) && applied(rec, server) < rec.layout.epoch) {
                _transport->send_layout(layout_for(rec, server));
            }
        }
        publish_outer(rec);
    }
    auto publish_outer(const VolumeRecord& rec) -> void {
        auto& sent = _outer_sent[rec.layout.volume_id];
        if (sent >= rec.layout.epoch || !complete(rec, rec.layout.epoch)) {
            return;
        }
        sent = rec.layout.epoch;
        for (const auto server : recipients(rec)) {
            if (!is_member(rec, server)) {
                _transport->send_layout(layout_for(rec, server));
            }
        }
    }

    [[nodiscard]] static auto is_member(const VolumeRecord& rec, std::uint64_t server) -> bool {
        return std::ranges::any_of(rec.layout.groups, [&](const auto& g) {
            return std::ranges::find(g.members, server, &proto::LayoutMember::server_id) !=
                   g.members.end();
        });
    }

    // The lowest epoch `server` reported applied over the volume's groups
    // it is a member of.
    [[nodiscard]] auto applied(const VolumeRecord& rec, std::uint64_t server) const
        -> std::uint64_t {
        std::optional<std::uint64_t> low;
        for (const auto& g : rec.layout.groups) {
            if (std::ranges::find(g.members, server, &proto::LayoutMember::server_id) ==
                g.members.end()) {
                continue;
            }
            const auto it = _applied.find({g.group_id, server});
            const auto e = it == _applied.end() ? 0 : it->second;
            low = low ? std::min(*low, e) : e;
        }
        return low.value_or(0);
    }

    // Every group has committed `epoch`: some member applied it (a member
    // applies a layout only once its group committed it).
    [[nodiscard]] auto complete(const VolumeRecord& rec, std::uint64_t epoch) const -> bool {
        return std::ranges::all_of(rec.layout.groups, [&](const auto& g) {
            return std::ranges::any_of(g.members, [&](const auto& m) {
                const auto it = _applied.find({g.group_id, m.server_id});
                return it != _applied.end() && it->second >= epoch;
            });
        });
    }

    // ---- migrations -----------------------------------------------------

    // delete_volume() without the migration check: a migration's own
    // delete of the end that no longer serves (`keep_lineage` when the
    // end that serves is on hold).
    [[nodiscard]] auto delete_now(std::uint64_t volume, Time now, bool keep_lineage = false)
        -> std::expected<void, Error> {
        auto v = settled(volume);
        if (!v) {
            return std::unexpected(v.error());
        }
        if (!(*v)->layout.attachments.empty()) {
            return std::unexpected(Error::attached);
        }
        Decision d;
        d.kind = Decision::Kind::delete_volume;
        d.volume_id = volume;
        d.lineage_id = (*v)->layout.lineage_id;
        d.keep_lineage = keep_lineage;
        propose(d, now);
        return {};
    }

    [[nodiscard]] static auto is_khold_end(const MigrationRecord& m, std::uint64_t volume) -> bool {
        using B = proto::MirrorBackend;
        return (m.source.backend == B::khold && m.source.volume_id == volume) ||
               (m.target.backend == B::khold && m.target.volume_id == volume);
    }

    auto propose_migration(const MigrationRecord& r, bool done) -> void {
        Decision d;
        d.kind = Decision::Kind::migration;
        d.migration_id = r.id;
        d.migration_done = done;
        if (!done) {
            d.migration = r;
        }
        using B = proto::MirrorBackend;
        _proposed_migrations.insert(r.id);
        _proposed_migration_ends[r.id] = {r.source.backend == B::khold ? r.source.volume_id : 0,
                                          r.target.backend == B::khold ? r.target.volume_id : 0};
        _transport->propose(d);
    }

    auto apply_migration(const Decision& d, Time now) -> void {
        _proposed_migrations.erase(d.migration_id);
        _proposed_migration_ends.erase(d.migration_id);
        const auto it = _migrations.find(d.migration_id);
        if (d.migration_done) {
            if (it == _migrations.end()) {
                return;  // replayed
            }
            const auto m = it->second;
            _migrations.erase(it);
            _hold_ready.erase(m.id);
            _mirroring.erase(m.id);
            _transport->migration_changed(m, true);
            // The end that no longer serves goes (its attachments are
            // already gone from its layout).
            // When the end that serves is on hold, the lineage's last khold
            // volume going is not the lineage going: its key must stay.
            const bool cut = m.state == MigrationState::cut_over;
            const auto& gone = cut ? m.source : m.target;
            const auto& serving = cut ? m.target : m.source;
            if (gone.backend == proto::MirrorBackend::khold) {
                (void)delete_now(gone.volume_id, now,
                                 serving.backend == proto::MirrorBackend::hold);
            }
            return;
        }
        if (!d.migration) {
            return;
        }
        const auto& next = *d.migration;
        if (it != _migrations.end() && it->second == next) {
            return;  // replayed
        }
        _migrations[next.id] = next;
        _transport->migration_changed(next, false);
        drive(_migrations[next.id], now);
    }

    // What a khold end's layout must say in the migration's state.
    [[nodiscard]] static auto wanted(const MigrationRecord& m, const proto::VolumeLayout& now,
                                     bool source) -> proto::VolumeLayout {
        auto l = now;
        const auto& peer = source ? m.target : m.source;
        const auto flag =
            source ? proto::layout_flags::mirror_source : proto::layout_flags::mirror_target;
        l.flags &= ~(proto::layout_flags::mirror_source | proto::layout_flags::mirror_target);
        l.mirror = {};
        switch (m.state) {
            case MigrationState::prepare:
            case MigrationState::mirror:
            case MigrationState::copy:
                l.flags |= flag;
                l.mirror = {peer.backend, static_cast<proto::MirrorPhase>(m.state), peer.volume_id};
                break;
            case MigrationState::cut_over:
                if (source) {
                    l.attachments.clear();  // fenced: the target alone serves
                }
                break;
            case MigrationState::stop:
                if (!source) {
                    l.attachments.clear();  // the source alone serves
                }
                break;
        }
        return l;
    }

    [[nodiscard]] static auto same_shape(const proto::VolumeLayout& a, const proto::VolumeLayout& b)
        -> bool {
        return a.flags == b.flags && a.mirror == b.mirror && a.attachments == b.attachments;
    }

    // Proposes each khold end's layout for the state when it differs.
    auto drive(const MigrationRecord& m, Time now) -> void {
        for (const bool source : {true, false}) {
            const auto& end = source ? m.source : m.target;
            if (end.backend != proto::MirrorBackend::khold) {
                continue;
            }
            const auto it = _volumes.find(end.volume_id);
            if (it == _volumes.end() || _proposed.contains(end.volume_id)) {
                continue;  // not created yet, or a decision is in flight
            }
            auto& rec = it->second;
            const auto want = wanted(m, rec.layout, source);
            if (same_shape(want, rec.layout)) {
                continue;
            }
            auto next = want;
            ++next.epoch;
            propose(layout_decision(rec, std::move(next)), now);
        }
    }

    // Every khold end has committed the state's layout and the host said
    // the hold end (if any) acted on the state.
    [[nodiscard]] auto ends_settled(const MigrationRecord& m, Time now) const -> bool {
        (void)now;
        for (const bool source : {true, false}) {
            const auto& end = source ? m.source : m.target;
            if (end.backend == proto::MirrorBackend::hold) {
                const auto r = _hold_ready.find(m.id);
                if (r == _hold_ready.end() || r->second != m.state) {
                    return false;
                }
                continue;
            }
            const auto it = _volumes.find(end.volume_id);
            if (it == _volumes.end() || _proposed.contains(end.volume_id)) {
                return false;
            }
            const auto& rec = it->second;
            if (!same_shape(wanted(m, rec.layout, source), rec.layout) ||
                !complete(rec, rec.layout.epoch)) {
                return false;
            }
        }
        return true;
    }

    // An initiator says it writes to the migration's target as well: the
    // report names the target volume and comes from the attachment's
    // server, and the attachment and generation must be one it mirrors.
    auto note_mirroring(std::uint64_t server, const proto::AttachmentStatus& a) -> void {
        for (const auto& [id, m] : _migrations) {
            if (m.state != MigrationState::mirror || m.target.volume_id != a.volume_id) {
                continue;
            }
            if (std::ranges::none_of(m.attachments, [&](const proto::VolumeAttachment& v) {
                    return v.attachment_id == a.attachment_id && v.generation == a.generation &&
                           v.server_id == server;
                })) {
                continue;
            }
            _mirroring[id].insert({a.attachment_id, a.generation});
        }
    }

    // Every attachment of the migration has reported mirroring.
    [[nodiscard]] auto initiators_mirror(const MigrationRecord& m) const -> bool {
        const auto it = _mirroring.find(m.id);
        return std::ranges::all_of(m.attachments, [&](const proto::VolumeAttachment& v) {
            return it != _mirroring.end() && it->second.contains({v.attachment_id, v.generation});
        });
    }

    // Moves each migration on when its ends have caught up.
    auto drive_migrations(Time now) -> void {
        for (const auto& [id, m] : _migrations) {
            if (_proposed_migrations.contains(id)) {
                continue;
            }
            drive(m, now);
            if (!ends_settled(m, now)) {
                continue;
            }
            auto next = m;
            switch (m.state) {
                case MigrationState::prepare:
                    next.state = m.attached ? MigrationState::mirror : MigrationState::copy;
                    propose_migration(next, false);
                    break;
                case MigrationState::mirror:
                    if (!initiators_mirror(m)) {
                        break;  // a guest write could still reach only the source
                    }
                    next.state = MigrationState::copy;
                    propose_migration(next, false);
                    break;
                case MigrationState::copy:
                    break;  // copy_complete() moves on
                case MigrationState::cut_over:
                case MigrationState::stop:
                    propose_migration(m, true);
                    break;
            }
        }
    }

    Transport* _transport;
    Inventory* _inventory;
    Options _options;
    std::map<std::uint64_t, VolumeRecord> _volumes;
    std::map<std::uint64_t, Placement> _pending_new;  // placed, first layout not committed
    std::set<std::uint64_t> _proposed;                // volumes with a decision in flight
    std::vector<std::uint64_t> _erased;
    std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t> _applied;  // (group, server)
    std::map<std::uint64_t, Time> _published;
    // The newest epoch sent to each volume's gateways and attachment
    // servers (soft state: a new leader sends again).
    std::map<std::uint64_t, std::uint64_t> _outer_sent;
    std::optional<PlacementError> _last_placement_error;
    std::map<std::uint64_t, PendingChange> _pending_change;
    // Soft state from reports and operator requests, rebuilt after restore.
    std::map<std::uint64_t, Time> _heard;
    std::map<MemberKey, MemberStatus> _status;
    std::set<MemberKey> _failed;
    std::map<MemberKey, Time> _lagging_since;
    std::set<MemberKey> _requested;
    std::map<MemberKey, MoveReason> _last_moves;
    std::optional<Time> _started;
    // Committed.
    std::set<std::uint64_t> _draining;
    std::set<std::uint64_t> _cordoned;
    std::set<std::pair<Decision::Kind, std::uint64_t>> _proposed_server;
    std::set<std::uint64_t> _lost;
    std::map<std::uint64_t, MigrationRecord> _migrations;
    // Migration decisions in flight, with their khold ends (0: hold).
    std::set<std::uint64_t> _proposed_migrations;
    std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> _proposed_migration_ends;
    // Soft: the state each migration's hold end last acted on (host).
    std::map<std::uint64_t, MigrationState> _hold_ready;
    // Soft: per migration in state mirror, the (attachment, generation)
    // pairs whose initiators reported mirroring. Initiators report again
    // on every layout they follow while mirroring, so a new leader, which
    // sends every layout again, hears them again.
    std::map<std::uint64_t, std::set<std::pair<std::uint64_t, std::uint32_t>>> _mirroring;
};

}  // namespace kythira::khold::controller
