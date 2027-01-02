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
#include <kythira/khold/snapshot_geometry.hpp>

#include <raft/recovery_mode.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <initializer_list>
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

// ---- snapshots (task 27f; design "Phase 2: snapshots") --------------------

enum class SnapshotState : std::uint8_t {
    queued = 1,     // waits for its cut: one cut per volume at a time
    cutting = 2,    // its cut ID is taken: prepare and commit, or abort
    uploading = 3,  // the cut is consistent: groups upload, then the host assembles
    failing = 4,    // given up: its cut is being aborted in every group
    failed = 5,
    completed = 6,  // `name` is the manifest's
    deleting = 7,   // its manifest goes with the lineage's next sweep
    // A clone's cut only (task 28d): the cut is committed and the clone
    // exists, hydrating from it; once every clone group is hydrated (or
    // the clone is deleted) it goes failing, so the cut is aborted
    // everywhere, then failed, and the record goes.
    cloning = 8,
};

// A clone's first layout, without its source section (the cut ID is not
// known until the cut is taken), and its groups' preferred leaders.
struct CloneTarget {
    proto::VolumeLayout layout;
    std::vector<std::uint64_t> leaders;
    std::uint32_t hydrate_mib_per_s{0};
    bool fast{false};
    friend auto operator==(const CloneTarget&, const CloneTarget&) -> bool = default;
};

// A clone's cut record has this bit over the clone's volume ID as its ID,
// which snapshots never use.
inline constexpr std::uint64_t clone_record_bit = std::uint64_t{1} << 63U;
[[nodiscard]] constexpr auto clone_record_id(std::uint64_t clone_volume) noexcept -> std::uint64_t {
    return clone_record_bit | clone_volume;
}

// A snapshot as committed. The snapshots of a multi-volume CreateSnapshots
// share `set_id` (the first one's ID) and one cut ID.
struct SnapshotRecord {
    std::uint64_t id{0};
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t set_id{0};
    SnapshotState state{SnapshotState::queued};
    std::uint64_t cut_id{0};    // from cutting on (0 while queued)
    std::uint32_t attempts{0};  // uploads that failed so far
    // From uploading on: the volume's geometry at the cut, and the
    // volume's previous completed snapshot (zero for none).
    SnapshotGeometry geometry;
    proto::ManifestName parent{};
    proto::ManifestName name{};  // completed and deleting: the manifest's SHA-256
    // A clone's cut on `volume_id` (task 28d), never uploaded: ID
    // clone_record_id(clone->layout.volume_id), set_id the same.
    std::optional<CloneTarget> clone;
    friend auto operator==(const SnapshotRecord&, const SnapshotRecord&) -> bool = default;
};

// One snapshot of a CreateSnapshot(s) call.
struct SnapshotSpec {
    std::uint64_t snapshot_id{0};
    std::uint64_t volume_id{0};
};

// The host interleaves the cut's parts (lineage-<id>/parts/<volume>/<cut>/
// <g> for every g < geometry.width) into a version 2 manifest, stores it
// at snapshot_manifest_key and answers Controller::manifest_assembled with
// its name. Stores a manifest the same parts always give the same bytes,
// so asking again is harmless.
struct AssembleRequest {
    std::uint64_t snapshot_id{0};
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t cut_id{0};
    std::uint32_t store_id{0};
    SnapshotGeometry geometry;
    proto::ManifestName parent{};
    friend auto operator==(const AssembleRequest&, const AssembleRequest&) -> bool = default;
};

// The host deletes the `remove` manifests of the lineage, then lists
// lineage-<id>/chunks/ and parts/ and deletes every chunk that no `keep`
// manifest and no kept part names, and every part that is not kept: a
// part of volume v and cut c is kept when `floors` has v with c at or
// above its floor (a volume missing from `floors` has none left). It
// answers Controller::lineage_swept.
struct SweepRequest {
    std::uint64_t lineage_id{0};
    std::uint32_t store_id{0};
    std::vector<proto::ManifestName> remove;
    std::vector<proto::ManifestName> keep;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> floors;  // (volume, cut), ascending
    friend auto operator==(const SweepRequest&, const SweepRequest&) -> bool = default;
};

enum class AssembleError : std::uint8_t {
    missing_part,  // a part is not there (or not yet): the upload runs again
    bad_part,      // a part fails to decode or disagrees with the geometry
    store_failed,  // the store refused or timed out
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
        snapshot,         // snapshot records, the next cut ID, a part floor, a stored lineage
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
    // snapshot: records as they are to be, and records that go.
    std::vector<SnapshotRecord> snapshots;
    std::vector<std::uint64_t> snapshots_removed;
    std::uint64_t next_cut_id{0};  // non-zero: cut IDs below it are taken
    // (volume, cut): the volume's parts below the cut are nobody's base.
    std::optional<std::pair<std::uint64_t, std::uint64_t>> part_floor;
    // (lineage, stored): the store may hold objects of the lineage.
    std::vector<std::pair<std::uint64_t, bool>> lineage_stored;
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
    // Snapshots (task 27f). A host that never calls create_snapshots needs
    // none of these. `op` is unsigned (key_id set): sign it and send it on
    // op.server_id's controller link, as a layout.
    virtual auto send_volume_op(const proto::VolumeOp& op) -> void { (void)op; }
    virtual auto assemble_manifest(const AssembleRequest& r) -> void { (void)r; }
    virtual auto sweep_lineage(const SweepRequest& r) -> void { (void)r; }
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

// What a new volume starts from (task 28d; design "Phase 2: restore,
// hydration and clones"). A snapshot is one of this controller's
// completed snapshots: restored under its own lineage the volume's key
// reads its chunks and the group leaders fetch them, under another one
// the key is foreign and oar-blk hydrates. An image is a manifest the
// caller names (always foreign-keyed). `fast` (Requirement 11.5) walks at
// Options::fast_hydrate_mib_per_s and refuses attachments until every
// group reports itself hydrated; `hydrate_mib_per_s` zero takes the
// default rate. A clone (Requirement 11.6) is of a volume of this
// controller, hydrated and not migrating, and keeps its lineage, size,
// block size, stripe unit and width: column g hydrates from the source's
// column g, read from a `clone` cut on the source that stays open until
// every clone group is hydrated.
struct VolumeSource {
    enum class Kind : std::uint8_t {
        snapshot,
        image,
        clone
    };
    Kind kind{Kind::snapshot};
    std::uint64_t snapshot_id{0};    // snapshot
    std::uint64_t source_volume{0};  // clone
    std::uint32_t store_id{0};       // image
    proto::ManifestName manifest_name{};
    std::uint8_t chunk_shift{SnapshotGeometry::default_chunk_shift};
    bool fast{false};
    std::uint32_t hydrate_mib_per_s{0};
    friend auto operator==(const VolumeSource&, const VolumeSource&) -> bool = default;
};

struct VolumeSpec {
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{proto::block_size_4096};
    std::uint32_t stripe_unit{std::uint32_t{1} << 20U};
    VolumeClass volume_class{};
    bool multi_attach{false};
    std::optional<VolumeSource> source;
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
    // Snapshots (task 27f): the prepare's hold (Requirement 11.9), the
    // store the nodes and the host use, failed uploads before a snapshot
    // fails (at most 31), the back-off after a failed cut, upload or
    // sweep, and how long a commit or abort may go unanswered.
    Time cut_timeout{100};
    std::uint32_t snapshot_store{1};
    std::uint32_t max_upload_attempts{8};
    Time snapshot_retry{1000};
    Time op_timeout{10'000};
    // Restores (task 28d): the background walk's rate per volume, and a
    // fast restore's.
    std::uint32_t hydrate_mib_per_s{64};
    std::uint32_t fast_hydrate_mib_per_s{1000};
    // Recovery mode (az-cold-start Requirement 7): the mass-silence
    // fraction that enters it at start, the reported fraction that ends
    // it, and its longest run.
    raft::recovery_config recovery{};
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

// Recovery mode (az-cold-start Requirement 7, task 12b). A controller
// that starts on a new leader after a whole-AZ power loss finds most of
// its servers not yet back, and their groups' leaders soon hold them
// lagging; replacing those replicas would rebuild the fleet onto the few
// servers that booted first. So while recovery mode holds, tick()
// replaces nothing by itself (no replacement for a failed store, a lag,
// a drain or a full drive: Requirements 6.2 and 7.2) and keeps doing
// everything else (layouts, attaches, reports, snapshots: 7.3). What the
// operator asks for still runs: a replica on a server the operator
// declared lost, and move_replica().
//
// It is entered by start_recovery() on a new leader when more than the
// mass-silence fraction of the servers in service (registered, not
// declared lost) is not linked, as the host's evidence says, or by
// begin_recovery() (a drill). It ends (7.4) once the reported fraction of
// them has sent this controller a report, its time since the start ran
// out, or end_recovery(). At the end the lag clocks of every replica held
// lagging restart (7.4's hand-off): a server still silent is replaced one
// resync window later, within each server's rebuild allowance, never all
// at once. Entry and exit are events (7.5) the host takes with
// take_recovery_events().
//
// Recovery mode is the leader's, not committed: each new leader judges
// afresh from the links it sees, as 7.1 says (when they start), and its
// time counts from its own start. A drill therefore ends with its
// leader's term. A rebuild within one leadership (a failed commit) keeps
// it: recovery_carry() and carry_recovery().
using RecoveryMode = raft::recovery_mode<std::uint64_t>;

struct RecoveryEvent {
    bool entered{true};  // false: exited
    Time at{0};
    std::optional<raft::recovery_entry> entry;  // entered
    std::optional<raft::recovery_exit> exit;    // exited
    // Exited: the servers in service that never reported.
    std::vector<std::uint64_t> still_silent;
    friend auto operator==(const RecoveryEvent&, const RecoveryEvent&) -> bool = default;
};

struct RecoveryStatus {
    raft::recovery_status mode;
    std::uint64_t entries{0};  // times this controller entered it
    std::size_t held{0};       // replacements the last tick held back
    // Active: the servers in service that have not reported yet. Else the
    // ones still silent when it last ended.
    std::vector<std::uint64_t> silent;
};

// What a rebuild within one leadership keeps.
struct RecoveryCarry {
    RecoveryMode mode;
    std::uint64_t entries{0};
    std::vector<std::uint64_t> last_silent;
    std::vector<RecoveryEvent> events;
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
    bad_state,     // the migration (or snapshot) is past the point the call needs
    snapshotting,  // a snapshot of the volume is between its cut and its end
    duplicate_snapshot,
    unknown_snapshot,
    hydrating,  // the volume (or one restored from the snapshot) is not hydrated yet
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
        case Error::snapshotting:
            return "snapshotting";
        case Error::duplicate_snapshot:
            return "duplicate_snapshot";
        case Error::unknown_snapshot:
            return "unknown_snapshot";
        case Error::hydrating:
            return "hydrating";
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
    std::vector<SnapshotRecord> snapshots;    // ascending IDs
    std::uint64_t next_cut_id{1};
    std::vector<std::pair<std::uint64_t, std::uint64_t>> part_floors;  // (volume, cut), ascending
    std::vector<std::uint64_t> stored;                                 // ascending lineage IDs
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
            if (end.backend == B::khold && snapshotting(end.volume_id, true)) {
                return std::unexpected(Error::snapshotting);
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
                t.source.has_value() || (block_size != 0 && t.block_size != block_size) ||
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
        auto source = layout_source(spec);
        if (!source) {
            return std::unexpected(source.error());
        }
        const bool clone = *source && (*source)->kind == proto::LayoutSourceKind::volume_cut;
        const VolumeRequest req{
            .capacity_bytes = spec.capacity_blocks * spec.block_size,
            .iops = spec.volume_class.iops,
            .mib_per_s = spec.volume_class.mib_per_s,
            .data_replicas = spec.volume_class.data_replicas,
            .witnesses = spec.volume_class.witnesses,
            .width = clone ? static_cast<std::uint16_t>(
                                 _volumes.at((*source)->source_volume).layout.groups.size())
                           : std::uint16_t{0}};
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
        if (*source) {
            l.flags |= proto::layout_flags::sourced;
            l.source = **source;
        }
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
        if (clone) {
            // The cut comes first: the clone's layout, which names it, is
            // committed with the record's move to cloning (cut_committed).
            const auto& src = **source;
            l.flags &= static_cast<std::uint16_t>(~proto::layout_flags::sourced);
            l.source.reset();
            SnapshotRecord r;
            r.id = clone_record_id(spec.volume_id);
            r.volume_id = src.source_volume;
            r.lineage_id = spec.lineage_id;
            r.set_id = r.id;
            r.clone = CloneTarget{.layout = std::move(l),
                                  .leaders = d.leaders,
                                  .hydrate_mib_per_s = src.hydrate_mib_per_s,
                                  .fast = (src.flags & proto::source_flags::fast) != 0};
            Decision c;
            c.kind = Decision::Kind::snapshot;
            c.snapshots.push_back(std::move(r));
            _inventory->reserve(*placed);
            _pending_new[spec.volume_id] = *placed;
            _last_placement_error.reset();
            propose_snapshot(std::move(c), now);
            return {};
        }
        d.layout = std::move(l);
        // Reserved now, so that the next placement sees it before this one
        // commits; a controller rebuilt from committed state reserves what
        // committed.
        _inventory->reserve(*placed);
        _pending_new[spec.volume_id] = *placed;
        if (d.layout->source) {
            _pending_sources[spec.volume_id] = *d.layout->source;
        }
        _last_placement_error.reset();
        propose(d, now);
        return {};
    }

    // The layout's source section for a restore, nothing for an empty
    // volume. A snapshot must be completed, of the same block size, no
    // larger than the volume (the column past it reads as zeros) and
    // chunked no wider than the stripe unit; restored under another
    // lineage its chunks are foreign-keyed, which a fast restore cannot
    // be (the leaders would have nothing to walk with).
    [[nodiscard]] auto layout_source(const VolumeSpec& spec) const
        -> std::expected<std::optional<proto::LayoutSource>, Error> {
        if (!spec.source) {
            return std::optional<proto::LayoutSource>{};
        }
        const auto& src = *spec.source;
        proto::LayoutSource s;
        if (src.kind == VolumeSource::Kind::snapshot) {
            const auto it = _snapshots.find(src.snapshot_id);
            if (it == _snapshots.end() || _proposed_snapshots.contains(src.snapshot_id)) {
                return std::unexpected(Error::unknown_snapshot);
            }
            const auto& r = it->second;
            if (r.state != SnapshotState::completed) {
                return std::unexpected(Error::bad_state);
            }
            if (r.geometry.block_size != spec.block_size ||
                r.geometry.capacity_blocks > spec.capacity_blocks) {
                return std::unexpected(Error::bad_spec);
            }
            s.kind = proto::LayoutSourceKind::snapshot;
            s.chunk_shift = r.geometry.chunk_shift;
            s.store_id = _options.snapshot_store;
            s.manifest_name = r.name;
            if (r.lineage_id != spec.lineage_id) {
                s.flags |= proto::source_flags::foreign_key;
            }
        } else if (src.kind == VolumeSource::Kind::image) {
            s.kind = proto::LayoutSourceKind::image;
            s.chunk_shift = src.chunk_shift;
            s.store_id = src.store_id;
            s.manifest_name = src.manifest_name;
            s.flags |= proto::source_flags::foreign_key;
        } else {
            const auto v = _volumes.find(src.source_volume);
            if (v == _volumes.end() || _proposed.contains(src.source_volume)) {
                return std::unexpected(v == _volumes.end() ? Error::unknown_volume
                                                           : Error::pending);
            }
            const auto& l = v->second.layout;
            if (migrating(src.source_volume)) {
                return std::unexpected(Error::migrating);
            }
            if (!hydrated(src.source_volume)) {
                return std::unexpected(Error::hydrating);  // its own source is not all there
            }
            const auto geometry = SnapshotGeometry::of(l);
            if (!geometry || l.lineage_id != spec.lineage_id ||
                l.capacity_blocks != spec.capacity_blocks || l.block_size != spec.block_size ||
                l.stripe_unit != spec.stripe_unit) {
                return std::unexpected(Error::bad_spec);
            }
            s.kind = proto::LayoutSourceKind::volume_cut;
            s.chunk_shift = geometry->chunk_shift;
            s.source_volume = src.source_volume;
            s.cut_id = 1;  // checked as any cut; the real one is taken later
        }
        if (src.fast) {
            s.flags |= proto::source_flags::fast;
        }
        s.hydrate_mib_per_s = src.hydrate_mib_per_s != 0 ? src.hydrate_mib_per_s
                              : src.fast                 ? _options.fast_hydrate_mib_per_s
                                                         : _options.hydrate_mib_per_s;
        if (!proto::detail::check_source(s, spec.stripe_unit)) {  // what the codec refuses
            return std::unexpected(Error::bad_spec);
        }
        if (s.kind == proto::LayoutSourceKind::volume_cut) {
            s.cut_id = 0;
        }
        return std::optional<proto::LayoutSource>{s};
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
        if (rec.layout.source && (rec.layout.source->flags & proto::source_flags::fast) != 0 &&
            !hydrated(volume)) {
            return std::unexpected(Error::hydrating);  // a fast restore attaches hydrated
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
        if (snapshotting(volume, false)) {
            return std::unexpected(Error::snapshotting);  // the cut's geometry must hold
        }
        if (!hydrated(volume)) {
            return std::unexpected(Error::hydrating);  // the bitmap covers the old column
        }
        if (cloned_from(volume)) {
            return std::unexpected(Error::snapshotting);  // a clone keeps the source's size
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
        if (snapshotting(volume, true)) {
            return std::unexpected(Error::snapshotting);  // its snapshots outlive it once made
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

    // ---- recovery mode (az-cold-start task 12b) -------------------------

    // On a new leader, once restored: enters recovery mode when more than
    // Options::recovery's mass-silence fraction of the servers in service
    // is not `linked`. Without evidence (an empty function) every server
    // counts as linked and it does not enter. Call once per leadership.
    auto start_recovery(Time now, const std::function<bool(std::uint64_t)>& linked) -> void {
        const bool was = _recovery.active();
        auto in = in_service();
        std::set<std::uint64_t> up;
        for (const auto id : in) {
            if (!linked || linked(id)) {
                up.insert(id);
            }
        }
        _recovery.start(clock_of(now), std::move(in), up);
        observe_recovery(was, now);
    }
    // BeginRecovery: a drill, counted from now.
    auto begin_recovery(Time now) -> std::expected<void, Error> {
        const bool was = _recovery.active();
        _recovery.set_in_service(clock_of(now), in_service());
        _recovery.begin(clock_of(now));
        observe_recovery(was, now);
        return {};
    }
    // EndRecovery.
    auto end_recovery(Time now) -> std::expected<void, Error> {
        const bool was = _recovery.active();
        _recovery.end(clock_of(now));
        observe_recovery(was, now);
        return {};
    }
    [[nodiscard]] auto recovering() const noexcept -> bool { return _recovery.active(); }
    [[nodiscard]] auto recovery() const -> RecoveryStatus {
        return {.mode = _recovery.status(),
                .entries = _recovery_entries,
                .held = _recovery_held,
                .silent = _recovery.active() ? _recovery.silent_hosts() : _recovery_last_silent};
    }
    // Entries and exits since the last call, oldest first (at most 16).
    [[nodiscard]] auto take_recovery_events() -> std::vector<RecoveryEvent> {
        return std::exchange(_recovery_events, {});
    }
    [[nodiscard]] auto recovery_carry() const -> RecoveryCarry {
        return {.mode = _recovery,
                .entries = _recovery_entries,
                .last_silent = _recovery_last_silent,
                .events = _recovery_events};
    }
    auto carry_recovery(RecoveryCarry c) -> void {
        _recovery = std::move(c.mode);
        _recovery_entries = c.entries;
        _recovery_last_silent = std::move(c.last_silent);
        _recovery_events = std::move(c.events);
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

    // ---- snapshots (task 27f; design "Phase 2: snapshots") -------------------
    //
    // A snapshot is committed queued, then takes a cut ID (committed:
    // cutting) before any op goes out, so a new leader knows every cut
    // that might be open in the groups and aborts it (design "The cut").
    // Prepare goes to each group's leader (the newest-term leader its
    // status reports say), commit to the servers that prepared, once every
    // group of every volume of the set answered; anything else, or no
    // answer within cut_timeout, aborts the cut in every group and
    // requeues the set after snapshot_retry. Once committed uploading
    // (with the volume's geometry and parent), each group's leader
    // uploads its column; ops are per server and volume, and their
    // outcomes' `detail` says which group indices are done, so a partial
    // failure resends to the current leaders and finished groups answer at
    // once. When every group is done the host assembles the manifest
    // (Transport::assemble_manifest); its name completes the snapshot, and
    // the cut becomes the volume's part floor: no group's base part is
    // older. A failure costs an attempt (committed, so op IDs never repeat
    // with another meaning); max_upload_attempts of them fail the
    // snapshot, which aborts its cut first (failing, then failed).
    //
    // Deleting a completed or failed snapshot marks it deleting; the
    // lineage's next sweep (Transport::sweep_lineage) removes its manifest
    // and every chunk and part nothing kept names, and only then is the
    // record gone. A lineage sweeps only while none of its snapshots
    // uploads, and no upload starts while it sweeps, so a node's HEAD never
    // races the deletion of the chunk it found. A lineage's key is erased
    // once it has no volume, no snapshot and nothing in the store.
    //
    // Op IDs are (cut << 16) | (volume's index in the set << 8) | (kind <<
    // 5) | n, n the upload attempt (committed) or the abort round: an ID
    // seen again by a node means the same op, and an `ok` it replays is
    // still true (a group that ended a cut never reopens it).

    // Queues one snapshot per spec, all cut at one point (Requirements
    // 11.1, 11.2). Refused for an unknown, pending or migrating volume, a
    // volume twice, a taken snapshot ID, or a volume too large for a
    // version 2 manifest (bad_spec).
    [[nodiscard]] auto create_snapshots(std::span<const SnapshotSpec> specs, Time now)
        -> std::expected<void, Error> {
        if (specs.empty() || specs.size() > max_snapshot_set) {
            return std::unexpected(Error::bad_spec);
        }
        Decision d;
        d.kind = Decision::Kind::snapshot;
        std::set<std::uint64_t> volumes;
        for (const auto& spec : specs) {
            if (spec.snapshot_id == 0 || (spec.snapshot_id & clone_record_bit) != 0 ||
                !volumes.insert(spec.volume_id).second) {
                return std::unexpected(Error::bad_spec);
            }
            if (_snapshots.contains(spec.snapshot_id) ||
                _proposed_snapshots.contains(spec.snapshot_id) ||
                std::ranges::any_of(d.snapshots,
                                    [&](const auto& r) { return r.id == spec.snapshot_id; })) {
                return std::unexpected(Error::duplicate_snapshot);
            }
            auto v = settled(spec.volume_id);
            if (!v) {
                return std::unexpected(v.error());
            }
            if (migrating(spec.volume_id)) {
                return std::unexpected(Error::migrating);
            }
            if (!SnapshotGeometry::of((*v)->layout)) {
                return std::unexpected(Error::bad_spec);
            }
            if (!hydrated(spec.volume_id)) {
                // An unhydrated chunk reads as zeros in a frozen view: the
                // upload would store holes for the source's data.
                return std::unexpected(Error::hydrating);
            }
            SnapshotRecord r;
            r.id = spec.snapshot_id;
            r.volume_id = spec.volume_id;
            r.lineage_id = (*v)->layout.lineage_id;
            r.set_id = specs.front().snapshot_id;
            d.snapshots.push_back(r);
        }
        propose_snapshot(std::move(d), now);
        return {};
    }

    // Deletes a snapshot (Requirement 11.8): a queued one at once, a
    // completed or failed one through its lineage's next sweep. One whose
    // cut is underway is refused (snapshotting), as is one being deleted
    // already (bad_state).
    [[nodiscard]] auto delete_snapshot(std::uint64_t id, Time now) -> std::expected<void, Error> {
        if ((id & clone_record_bit) != 0) {
            return std::unexpected(Error::unknown_snapshot);  // a clone's cut ends by itself
        }
        const auto it = _snapshots.find(id);
        if (it == _snapshots.end()) {
            return std::unexpected(_proposed_snapshots.contains(id) ? Error::pending
                                                                    : Error::unknown_snapshot);
        }
        if (_proposed_snapshots.contains(id)) {
            return std::unexpected(Error::pending);
        }
        Decision d;
        d.kind = Decision::Kind::snapshot;
        switch (it->second.state) {
            case SnapshotState::queued:
                d.snapshots_removed.push_back(id);
                break;
            case SnapshotState::completed:
            case SnapshotState::failed: {
                if (restoring_from(it->second)) {
                    return std::unexpected(Error::hydrating);  // its chunks are still read
                }
                auto r = it->second;
                r.state = SnapshotState::deleting;
                d.snapshots.push_back(r);
                break;
            }
            case SnapshotState::deleting:
                return std::unexpected(Error::bad_state);
            case SnapshotState::cutting:
            case SnapshotState::uploading:
            case SnapshotState::failing:
            case SnapshotState::cloning:
                return std::unexpected(Error::snapshotting);
        }
        propose_snapshot(std::move(d), now);
        return {};
    }

    // The host's answer to assemble_manifest.
    auto manifest_assembled(std::uint64_t snapshot_id, std::uint64_t cut_id,
                            const std::expected<proto::ManifestName, AssembleError>& r, Time now)
        -> void {
        const auto it = _snapshots.find(snapshot_id);
        if (_assembling.erase(snapshot_id) == 0 || it == _snapshots.end() ||
            it->second.state != SnapshotState::uploading || it->second.cut_id != cut_id ||
            _proposed_snapshots.contains(snapshot_id)) {
            return;
        }
        if (!r) {
            _uploaded.erase(snapshot_id);
            upload_failed({it->second}, now);
            return;
        }
        auto rec = it->second;
        rec.state = SnapshotState::completed;
        rec.name = *r;
        Decision d;
        d.kind = Decision::Kind::snapshot;
        d.snapshots.push_back(rec);
        d.part_floor = std::pair{rec.volume_id, rec.cut_id};
        propose_snapshot(std::move(d), now);
    }

    // The host's answer to sweep_lineage.
    auto lineage_swept(std::uint64_t lineage, bool ok, Time now) -> void {
        const auto it = _sweeping.find(lineage);
        if (it == _sweeping.end()) {
            return;
        }
        auto covered = std::move(it->second);
        _sweeping.erase(it);
        if (!ok) {
            _sweep_after[lineage] = now + _options.snapshot_retry;
            return;
        }
        Decision d;
        d.kind = Decision::Kind::snapshot;
        for (const auto id : covered) {
            if (const auto s = _snapshots.find(id); s != _snapshots.end() &&
                                                    s->second.state == SnapshotState::deleting &&
                                                    !_proposed_snapshots.contains(id)) {
                d.snapshots_removed.push_back(id);
            }
        }
        const bool empty =
            !has_volume(lineage) && std::ranges::all_of(_snapshots, [&](const auto& kv) {
                return kv.second.lineage_id != lineage ||
                       std::ranges::find(d.snapshots_removed, kv.first) !=
                           d.snapshots_removed.end();
            });
        if (empty && _stored.contains(lineage)) {
            d.lineage_stored.emplace_back(lineage, false);
        }
        if (d.snapshots_removed.empty() && d.lineage_stored.empty()) {
            return;
        }
        propose_snapshot(std::move(d), now);
    }

    // A volume not yet hydrated reads the snapshot's chunks.
    [[nodiscard]] auto restoring_from(const SnapshotRecord& r) const -> bool {
        if (r.state != SnapshotState::completed) {
            return false;
        }
        const auto from = [&](const proto::LayoutSource& s) {
            return s.kind == proto::LayoutSourceKind::snapshot &&
                   s.store_id == _options.snapshot_store && s.manifest_name == r.name;
        };
        return std::ranges::any_of(_volumes,
                                   [&](const auto& kv) {
                                       const auto& s = kv.second.layout.source;
                                       return s && from(*s) && !hydrated(kv.first);
                                   }) ||
               std::ranges::any_of(_pending_sources,
                                   [&](const auto& kv) { return from(kv.second); });
    }

    [[nodiscard]] auto snapshot(std::uint64_t id) const -> const SnapshotRecord* {
        const auto it = _snapshots.find(id);
        return it == _snapshots.end() ? nullptr : &it->second;
    }
    // Chunks uploaded and pending over the snapshot's groups, as their
    // leaders last reported them (snapshot_progress).
    [[nodiscard]] auto snapshot_progress(std::uint64_t id) const
        -> std::pair<std::uint64_t, std::uint64_t> {
        const auto it = _snapshots.find(id);
        if (it == _snapshots.end() || it->second.cut_id == 0) {
            return {0, 0};
        }
        std::pair<std::uint64_t, std::uint64_t> sum{0, 0};
        const auto& r = it->second;
        for (auto p = _progress.lower_bound({r.volume_id, r.cut_id, 0});
             p != _progress.end() && std::get<0>(p->first) == r.volume_id &&
             std::get<1>(p->first) == r.cut_id;
             ++p) {
            sum.first += p->second.first;
            sum.second += p->second.second;
        }
        return sum;
    }
    // A snapshot of `volume` is cut or being cut (or, with `queued`, waits
    // for its cut).
    [[nodiscard]] auto snapshotting(std::uint64_t volume, bool queued) const -> bool {
        return std::ranges::any_of(_snapshots, [&](const auto& kv) {
            const auto st = kv.second.state;
            return kv.second.volume_id == volume &&
                   (st == SnapshotState::cutting || st == SnapshotState::uploading ||
                    st == SnapshotState::failing || st == SnapshotState::cloning ||
                    (queued && st == SnapshotState::queued));
        });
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
            case Decision::Kind::snapshot:
                apply_snapshot(d, now);
                return;
        }
    }

    // A proposal the host could not commit (it lost leadership, say): the
    // controller forgets it, as a new leader would never have seen it.
    auto abandoned(const Decision& d) -> void {
        if (d.kind == Decision::Kind::snapshot) {
            forget_proposal(d);
            for (const auto& r : d.snapshots) {
                if (r.state == SnapshotState::cutting) {
                    _taking.erase(r.cut_id);  // the ID stays taken: never reused
                }
            }
            return;
        }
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
                _pending_sources.erase(d.volume_id);
            }
        }
    }

    auto on_report(const proto::Report& report, Time now) -> void {
        _heard[report.server_id] = now;
        if (_recovery.active()) {
            _recovery.host_reported(clock_of(now), report.server_id);
            observe_recovery(true, now);
        }
        if (const auto* s = std::get_if<proto::GroupStatus>(&report.body)) {
            for (const auto& e : s->entries) {
                const std::pair key{e.group_id, report.server_id};
                auto& applied = _applied[key];
                applied = std::max(applied, e.epoch);
                _status[key] = {e.epoch, e.state, e.lagging != 0, e.term, e.unhydrated_chunks};
                if (e.state == proto::GroupMemberState::store_failed) {
                    _failed.insert(key);
                }
                note_hydration(e.volume_id);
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
        } else if (const auto* o = std::get_if<proto::OpOutcome>(&report.body)) {
            on_outcome(report.server_id, *o, now);
        } else if (const auto* p = std::get_if<proto::SnapshotProgress>(&report.body)) {
            if (p->state == proto::SnapshotState::uploading) {
                _progress[{p->volume_id, p->cut_id, report.server_id}] = {p->chunks_done,
                                                                          p->chunks_total};
            }
        }
    }

    // Resends each volume's layout to members that have not reported it
    // applied, and to attachment servers while any group lags.
    auto tick(Time now) -> void {
        if (!_started) {
            _started = now;
        }
        if (_recovery.active()) {
            _recovery.set_in_service(clock_of(now), in_service());  // polls too
            observe_recovery(true, now);
        }
        finish_retiring();
        schedule(now);
        drive_migrations(now);
        drive_snapshots(now);
        for (auto& [id, rec] : _volumes) {
            publish_watchers(rec);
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
        // A restored volume (task 28d): its source, whether every group's
        // leader has reported its column hydrated, and the chunks the
        // leaders last reported unhydrated (groups with no leader report
        // yet count none). A fast restore is `creating` until hydrated.
        bool sourced{false};
        bool hydrated{false};
        bool creating{false};
        std::uint64_t unhydrated_chunks{0};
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
        h.sourced = rec->layout.source.has_value();
        h.hydrated = hydrated(volume);
        h.creating = h.sourced && !h.hydrated &&
                     (rec->layout.source->flags & proto::source_flags::fast) != 0;
        for (const auto& g : rec->layout.groups) {
            if (const auto it = _status.find({g.group_id, leader_of(g.group_id)});
                it != _status.end()) {
                h.unhydrated_chunks += it->second.unhydrated;
            }
        }
        return h;
    }

    // Every chunk of the volume holds its source's content (or the guest's
    // writes): true for a volume with no source, and from the first time
    // every group's leader reported none left, which later reports (a
    // replacement that has its own copy to fetch) do not undo.
    [[nodiscard]] auto hydrated(std::uint64_t volume) const -> bool {
        const auto it = _volumes.find(volume);
        return it != _volumes.end() &&
               (!it->second.layout.source.has_value() || _hydrated.contains(volume));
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
        export_snapshots(s);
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
        _pending_sources.clear();
        _hydrated.clear();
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
        restore_snapshots(s);
        for (const auto& [_, r] : _snapshots) {
            const auto clone = r.clone ? r.clone->layout.volume_id : 0;
            if (clone != 0 && !_volumes.contains(clone) &&
                (r.state == SnapshotState::queued || r.state == SnapshotState::cutting)) {
                VolumeRecord planned;
                planned.layout = r.clone->layout;
                planned.leaders = r.clone->leaders;
                const auto p = placement_of(planned);
                _inventory->reserve(p);
                _pending_new[clone] = p;
            }
        }
        _watch_sent.clear();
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
        std::uint64_t term{0};
        std::uint32_t unhydrated{0};  // column chunks still awaiting the source
    };
    using MemberKey = std::pair<std::uint64_t, std::uint64_t>;  // (group, server)

    // A sourced volume is hydrated once each group's newest leader reports
    // none left after applying a sourced layout (epoch 1 on: before it, a
    // member has not turned hydration on and reports zero).
    auto note_hydration(std::uint64_t volume) -> void {
        const auto it = _volumes.find(volume);
        if (it == _volumes.end() || !it->second.layout.source || _hydrated.contains(volume)) {
            return;
        }
        for (const auto& g : it->second.layout.groups) {
            const auto s = _status.find({g.group_id, leader_of(g.group_id)});
            if (s == _status.end() || s->second.state != proto::GroupMemberState::leader ||
                s->second.epoch == 0 || s->second.unhydrated != 0) {
                return;
            }
        }
        _hydrated.insert(volume);
    }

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

    // ---- recovery mode ----------------------------------------------------

    [[nodiscard]] static auto clock_of(Time now) -> std::chrono::steady_clock::time_point {
        return std::chrono::steady_clock::time_point{
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(now)};
    }
    // The servers recovery mode waits for: registered, not declared lost.
    [[nodiscard]] auto in_service() const -> std::set<std::uint64_t> {
        std::set<std::uint64_t> out;
        for (const auto& [id, _] : _inventory->servers()) {
            if (!_lost.contains(id)) {
                out.insert(id);
            }
        }
        return out;
    }
    // Requirement 7.2: tick() replaces nothing by itself; a replica on a
    // server the operator declared lost, or one the operator asked to
    // move, still moves.
    [[nodiscard]] auto held_in_recovery(MoveReason why, std::uint64_t server) const -> bool {
        if (_recovery.allows(raft::recovery_withheld_action::replace_replica)) {
            return false;
        }
        return why != MoveReason::server_lost && why != MoveReason::requested &&
               !_lost.contains(server);
    }
    // Records an entry or exit the last recovery call made.
    auto observe_recovery(bool was, Time now) -> void {
        constexpr std::size_t max_events = 16;
        const bool is = _recovery.active();
        if (was == is) {
            return;
        }
        RecoveryEvent e;
        e.entered = is;
        e.at = now;
        if (is) {
            ++_recovery_entries;
            e.entry = _recovery.status().entry;
        } else {
            e.exit = _recovery.status().last_exit;
            e.still_silent = _recovery.silent_hosts();
            _recovery_last_silent = e.still_silent;
            // Requirement 7.4: the silence rules start from the end, so the
            // replicas held lagging all along are not all replaced at the
            // next tick.
            for (auto& [_, since] : _lagging_since) {
                since = std::max(since, now);
            }
        }
        if (_recovery_events.size() == max_events) {
            _recovery_events.erase(_recovery_events.begin());
        }
        _recovery_events.push_back(std::move(e));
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
        _recovery_held = 0;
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
                        if (held_in_recovery(*why, m.server_id)) {
                            ++_recovery_held;
                            continue;
                        }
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
            _pending_sources.erase(id);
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
        _hydrated.erase(d.volume_id);
        _published.erase(d.volume_id);
        _outer_sent.erase(d.volume_id);
        std::erase_if(_watch_sent, [&](const auto& kv) { return kv.first.first == d.volume_id; });
        _part_floors.erase(d.volume_id);  // its parts go with the lineage's next sweep
        // The last volume of a lineage takes its key, unless the lineage's
        // snapshots (or what is left of them in the store) still need it,
        // or hold serves the lineage's other migration end (keep_lineage).
        if (!d.keep_lineage) {
            maybe_erase(lineage);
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

    // ---- snapshots (task 27f) -------------------------------------------------

    static constexpr std::size_t max_snapshot_set = 64;  // volumes cut together

    // One op of a round: to `server`, for snapshot `snapshot`'s volume,
    // expected to cover the groups in `want`.
    struct Ask {
        std::uint64_t server{0};
        std::uint64_t snapshot{0};
        std::uint64_t op_id{0};
        std::uint64_t epoch{0};
        std::uint64_t want{0};
        Time sent{0};
        bool answered{false};
        bool ok{false};
        std::uint64_t detail{0};
    };
    struct Round {
        Time started{0};
        std::vector<Ask> asks;
    };
    using RoundKey = std::pair<std::uint64_t, proto::VolumeOpKind>;  // (cut, kind)

    [[nodiscard]] static constexpr auto op_id_of(std::uint64_t cut, std::uint64_t index,
                                                 proto::VolumeOpKind kind, std::uint32_t n)
        -> std::uint64_t {
        return (cut << 16U) | ((index & 0xFFU) << 8U) | (static_cast<std::uint64_t>(kind) << 5U) |
               (n & 0x1FU);
    }
    [[nodiscard]] static constexpr auto all_groups(std::size_t width) -> std::uint64_t {
        return width >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << width) - 1;
    }
    [[nodiscard]] auto volume_groups(std::uint64_t volume) const -> std::uint64_t {
        const auto it = _volumes.find(volume);
        return it == _volumes.end() ? 0 : all_groups(it->second.layout.groups.size());
    }
    // The record's position among its set's records, by ID.
    [[nodiscard]] auto set_index(const SnapshotRecord& r) const -> std::uint64_t {
        return static_cast<std::uint64_t>(std::ranges::count_if(_snapshots, [&](const auto& kv) {
            return kv.second.set_id == r.set_id && kv.first < r.id;
        }));
    }
    // The newest-term leader the group's status reports name, or 0.
    [[nodiscard]] auto leader_of(std::uint64_t group) const -> std::uint64_t {
        std::uint64_t best = 0;
        std::uint64_t term = 0;
        for (auto it = _status.lower_bound({group, 0});
             it != _status.end() && it->first.first == group; ++it) {
            if (it->second.state == proto::GroupMemberState::leader &&
                (best == 0 || it->second.term > term)) {
                best = it->first.second;
                term = it->second.term;
            }
        }
        return best;
    }
    [[nodiscard]] auto has_volume(std::uint64_t lineage) const -> bool {
        return std::ranges::any_of(
            _volumes, [&](const auto& kv) { return kv.second.layout.lineage_id == lineage; });
    }
    [[nodiscard]] auto has_snapshot(std::uint64_t lineage) const -> bool {
        return std::ranges::any_of(_snapshots,
                                   [&](const auto& kv) { return kv.second.lineage_id == lineage; });
    }
    // The records of cut `cut` in one of `states`, not being decided on.
    [[nodiscard]] auto cut_records(std::uint64_t cut,
                                   std::initializer_list<SnapshotState> states) const
        -> std::vector<SnapshotRecord> {
        std::vector<SnapshotRecord> out;
        for (const auto& [id, r] : _snapshots) {
            if (r.cut_id == cut && std::ranges::find(states, r.state) != states.end() &&
                !_proposed_snapshots.contains(id)) {
                out.push_back(r);
            }
        }
        return out;
    }
    [[nodiscard]] auto uploaded_all(const SnapshotRecord& r) const -> bool {
        const auto it = _uploaded.find(r.id);
        const auto full = all_groups(r.geometry.width);
        return it != _uploaded.end() && (it->second & full) == full;
    }

    auto propose_snapshot(Decision d, Time now) -> void {
        (void)now;
        for (const auto& r : d.snapshots) {
            _proposed_snapshots.insert(r.id);
        }
        for (const auto id : d.snapshots_removed) {
            _proposed_snapshots.insert(id);
        }
        for (const auto& [lineage, _] : d.lineage_stored) {
            _proposed_lineages.insert(lineage);
        }
        _transport->propose(d);
    }

    auto forget_proposal(const Decision& d) -> void {
        for (const auto& r : d.snapshots) {
            _proposed_snapshots.erase(r.id);
        }
        for (const auto id : d.snapshots_removed) {
            _proposed_snapshots.erase(id);
        }
        for (const auto& [lineage, _] : d.lineage_stored) {
            _proposed_lineages.erase(lineage);
        }
    }

    auto apply_snapshot(const Decision& d, Time now) -> void {
        forget_proposal(d);
        apply_layout(d, now);  // a clone's first layout, with its record's move to cloning
        std::set<std::uint64_t> lineages;
        std::set<std::uint64_t> fresh;  // cuts this controller took, now committed
        for (const auto& r : d.snapshots) {
            _snapshots[r.id] = r;
            lineages.insert(r.lineage_id);
            if (r.state != SnapshotState::uploading) {
                _uploaded.erase(r.id);
                _assembling.erase(r.id);
            }
            if (r.state != SnapshotState::cutting && r.state != SnapshotState::failing) {
                _aborted.erase(r.id);
            }
            if (r.state == SnapshotState::cutting && _taking.erase(r.cut_id) != 0) {
                fresh.insert(r.cut_id);
            }
        }
        for (const auto id : d.snapshots_removed) {
            if (const auto it = _snapshots.find(id); it != _snapshots.end()) {
                lineages.insert(it->second.lineage_id);
                _snapshots.erase(it);
            }
            _uploaded.erase(id);
            _assembling.erase(id);
            _aborted.erase(id);
        }
        _next_cut = std::max(_next_cut, d.next_cut_id);
        _cut_next = std::max(_cut_next, _next_cut);
        if (d.part_floor && _volumes.contains(d.part_floor->first)) {
            auto& floor = _part_floors[d.part_floor->first];
            floor = std::max(floor, d.part_floor->second);
        }
        for (const auto& [lineage, stored] : d.lineage_stored) {
            if (stored) {
                _stored.insert(lineage);
            } else {
                _stored.erase(lineage);
            }
            lineages.insert(lineage);
        }
        for (const auto cut : fresh) {
            start_prepare(cut, now);
        }
        for (const auto lineage : lineages) {
            maybe_erase(lineage);
        }
    }

    // A lineage with no volume, no snapshot and nothing stored loses its key.
    auto maybe_erase(std::uint64_t lineage) -> void {
        if (lineage == 0 || has_volume(lineage) || has_snapshot(lineage) ||
            _stored.contains(lineage) || _proposed_lineages.contains(lineage) ||
            std::ranges::binary_search(_erased, lineage)) {
            return;
        }
        Decision e;
        e.kind = Decision::Kind::erase_lineage;
        e.lineage_id = lineage;
        _transport->propose(e);
    }

    // Asks for each record's volume, one per server leading some of its
    // groups; nothing if a group has no known leader.
    template<typename N>
    [[nodiscard]] auto leader_asks(const std::vector<SnapshotRecord>& records,
                                   proto::VolumeOpKind kind, N n) const
        -> std::optional<std::vector<Ask>> {
        std::vector<Ask> asks;
        for (const auto& r : records) {
            const auto v = _volumes.find(r.volume_id);
            if (v == _volumes.end()) {
                return std::nullopt;
            }
            const auto& l = v->second.layout;
            std::map<std::uint64_t, std::uint64_t> want;
            for (std::size_t g = 0; g < l.groups.size(); ++g) {
                const auto server = leader_of(l.groups[g].group_id);
                if (server == 0) {
                    return std::nullopt;
                }
                want[server] |= std::uint64_t{1} << g;
            }
            // A clone's prepare is CloneVolume (task 28d): its outcome names
            // that kind, so its op ID does too.
            const auto op_kind = kind == proto::VolumeOpKind::snapshot_prepare && r.clone
                                     ? proto::VolumeOpKind::clone
                                     : kind;
            const auto id = op_id_of(r.cut_id, set_index(r), op_kind, n(r));
            for (const auto& [server, mask] : want) {
                asks.push_back({.server = server,
                                .snapshot = r.id,
                                .op_id = id,
                                .epoch = l.epoch,
                                .want = mask,
                                .sent = Time{0},
                                .answered = false,
                                .ok = false,
                                .detail = 0});
            }
        }
        return asks;
    }

    auto send(Ask& a, proto::VolumeOpKind kind, Time now) -> void {
        const auto it = _snapshots.find(a.snapshot);
        if (it == _snapshots.end()) {
            return;
        }
        const auto& r = it->second;
        proto::VolumeOp op;
        op.key_id = _options.key_id;
        op.server_id = a.server;
        op.volume_id = r.volume_id;
        op.epoch = a.epoch;
        op.op_id = a.op_id;
        switch (kind) {
            case proto::VolumeOpKind::snapshot_prepare:
                if (r.clone) {
                    // khold has no replica generations; the wire needs a
                    // non-zero one, so the clone's is the first, 1.
                    op.args = proto::CloneVolume{.cut_id = r.cut_id,
                                                 .new_volume_id = r.clone->layout.volume_id,
                                                 .new_replica_gen = 1};
                    break;
                }
                op.args = proto::SnapshotPrepare{
                    .cut_id = r.cut_id,
                    .timeout_ms = static_cast<std::uint32_t>(
                        std::max<std::int64_t>(1, _options.cut_timeout.count()))};
                break;
            case proto::VolumeOpKind::snapshot_commit:
                op.args = proto::SnapshotCommit{.cut_id = r.cut_id, .uploader = a.server};
                break;
            case proto::VolumeOpKind::snapshot_abort:
                op.args = proto::SnapshotAbort{.cut_id = r.cut_id};
                break;
            case proto::VolumeOpKind::snapshot_upload:
                op.args = proto::SnapshotUpload{.cut_id = r.cut_id,
                                                .store_id = _options.snapshot_store,
                                                .parent_manifest = r.parent};
                break;
            default:
                return;
        }
        a.sent = now;
        _transport->send_volume_op(op);
    }

    auto start_round(std::uint64_t cut, proto::VolumeOpKind kind, std::vector<Ask> asks, Time now)
        -> void {
        auto& round = _rounds[{cut, kind}];
        round.started = now;
        round.asks = std::move(asks);
        for (auto& a : round.asks) {
            send(a, kind, now);
        }
    }

    // Every record's groups answered ok in the round.
    [[nodiscard]] auto covers(const Round& round) const -> bool {
        std::map<std::uint64_t, std::uint64_t> done;
        for (const auto& a : round.asks) {
            done[a.snapshot] |= a.ok ? a.detail : 0;
        }
        return std::ranges::all_of(done, [&](const auto& kv) {
            const auto it = _snapshots.find(kv.first);
            const auto full = it == _snapshots.end() ? 0 : volume_groups(it->second.volume_id);
            return full != 0 && (kv.second & full) == full;
        });
    }

    auto start_prepare(std::uint64_t cut, Time now) -> void {
        auto records = cut_records(cut, {SnapshotState::cutting});
        if (records.empty()) {
            return;
        }
        auto asks = leader_asks(records, proto::VolumeOpKind::snapshot_prepare,
                                [](const SnapshotRecord&) { return 0U; });
        if (!asks) {
            requeue(records, now);  // nothing went out for this cut
            return;
        }
        start_round(cut, proto::VolumeOpKind::snapshot_prepare, std::move(*asks), now);
    }

    auto start_commit(std::uint64_t cut, const std::vector<Ask>& prepared, Time now) -> void {
        std::vector<Ask> asks;
        for (const auto& p : prepared) {
            auto a = p;
            a.op_id = (p.op_id & ~std::uint64_t{0xFF}) |
                      (static_cast<std::uint64_t>(proto::VolumeOpKind::snapshot_commit) << 5U);
            a.answered = false;
            a.ok = false;
            a.detail = 0;
            asks.push_back(a);
        }
        start_round(cut, proto::VolumeOpKind::snapshot_commit, std::move(asks), now);
    }

    auto start_abort(std::uint64_t cut, Time now) -> void {
        auto records = cut_records(cut, {SnapshotState::cutting, SnapshotState::failing});
        if (records.empty()) {
            return;
        }
        const auto n = ++_abort_rounds[cut];
        auto asks = leader_asks(records, proto::VolumeOpKind::snapshot_abort,
                                [n](const SnapshotRecord&) { return n; });
        if (!asks) {
            _round_after[{cut, proto::VolumeOpKind::snapshot_abort}] =
                now + _options.snapshot_retry;
            return;
        }
        start_round(cut, proto::VolumeOpKind::snapshot_abort, std::move(*asks), now);
    }

    auto start_upload(std::uint64_t cut, Time now) -> void {
        std::vector<SnapshotRecord> records;
        for (const auto& r : cut_records(cut, {SnapshotState::uploading})) {
            if (_assembling.contains(r.id)) {
                continue;
            }
            if (uploaded_all(r)) {
                assemble(r);
            } else {
                records.push_back(r);
            }
        }
        if (records.empty()) {
            return;
        }
        auto asks = leader_asks(records, proto::VolumeOpKind::snapshot_upload,
                                [](const SnapshotRecord& r) { return r.attempts; });
        if (!asks) {
            _round_after[{cut, proto::VolumeOpKind::snapshot_upload}] =
                now + _options.snapshot_retry;
            return;
        }
        start_round(cut, proto::VolumeOpKind::snapshot_upload, std::move(*asks), now);
    }

    auto assemble(const SnapshotRecord& r) -> void {
        _assembling.insert(r.id);
        _transport->assemble_manifest({.snapshot_id = r.id,
                                       .volume_id = r.volume_id,
                                       .lineage_id = r.lineage_id,
                                       .cut_id = r.cut_id,
                                       .store_id = _options.snapshot_store,
                                       .geometry = r.geometry,
                                       .parent = r.parent});
    }

    // Back to queued after the cut was aborted (or never sent), to be cut
    // again after snapshot_retry.
    auto requeue(const std::vector<SnapshotRecord>& records, Time now) -> void {
        Decision d;
        d.kind = Decision::Kind::snapshot;
        for (auto r : records) {
            _cut_after[r.set_id] = now + _options.snapshot_retry;
            r.state =
                r.state == SnapshotState::failing ? SnapshotState::failed : SnapshotState::queued;
            if (r.state == SnapshotState::queued) {
                r.cut_id = 0;
            }
            d.snapshots.push_back(r);
        }
        if (!d.snapshots.empty()) {
            propose_snapshot(std::move(d), now);
        }
    }

    // Every group of the set committed the cut: it is consistent.
    auto cut_committed(std::uint64_t cut, Time now) -> void {
        auto records = cut_records(cut, {SnapshotState::cutting});
        Decision d;
        d.kind = Decision::Kind::snapshot;
        for (auto r : records) {
            if (r.clone) {
                clone_cut_committed(std::move(r), now);  // alone in its set
                continue;
            }
            const auto v = _volumes.find(r.volume_id);
            auto geometry = v == _volumes.end()
                                ? std::expected<SnapshotGeometry, GeometryError>{std::unexpected(
                                      GeometryError::bad_layout)}
                                : SnapshotGeometry::of(v->second.layout);
            if (!geometry) {
                r.state = SnapshotState::failing;  // cannot happen: resize waits
            } else {
                r.state = SnapshotState::uploading;
                r.geometry = *geometry;
                r.parent = latest_completed(r.volume_id);
                if (!_stored.contains(r.lineage_id) &&
                    std::ranges::none_of(d.lineage_stored,
                                         [&](const auto& s) { return s.first == r.lineage_id; })) {
                    d.lineage_stored.emplace_back(r.lineage_id, true);
                }
            }
            d.snapshots.push_back(r);
        }
        if (!d.snapshots.empty()) {
            propose_snapshot(std::move(d), now);
        }
    }

    // ---- clones (task 28d) ---------------------------------------------

    // A clone of the volume is queued, cutting or hydrating from it.
    [[nodiscard]] auto cloned_from(std::uint64_t volume) const -> bool {
        return std::ranges::any_of(_snapshots, [&](const auto& kv) {
            const auto st = kv.second.state;
            return kv.second.clone && kv.second.volume_id == volume &&
                   (st == SnapshotState::queued || st == SnapshotState::cutting ||
                    st == SnapshotState::cloning);
        });
    }

    // The clone's first layout, naming the committed cut.
    [[nodiscard]] auto clone_layout(const SnapshotRecord& r) const
        -> std::optional<proto::VolumeLayout> {
        const auto v = _volumes.find(r.volume_id);
        if (!r.clone || v == _volumes.end()) {
            return std::nullopt;
        }
        const auto geometry = SnapshotGeometry::of(v->second.layout);
        if (!geometry) {
            return std::nullopt;
        }
        auto l = r.clone->layout;
        proto::LayoutSource s;
        s.kind = proto::LayoutSourceKind::volume_cut;
        s.chunk_shift = geometry->chunk_shift;
        s.flags = r.clone->fast ? proto::source_flags::fast : std::uint8_t{0};
        s.hydrate_mib_per_s = r.clone->hydrate_mib_per_s;
        s.source_volume = r.volume_id;
        s.cut_id = r.cut_id;
        l.flags |= proto::layout_flags::sourced;
        l.source = s;
        return l;
    }

    // The source's groups all committed the clone's cut: the record moves
    // to cloning and the clone's first layout commits with it, in one
    // decision, so a cloning record always has its clone (or had it, and
    // it was deleted).
    auto clone_cut_committed(SnapshotRecord r, Time now) -> void {
        auto l = clone_layout(r);
        Decision d;
        d.kind = Decision::Kind::snapshot;
        if (!l) {
            r.state = SnapshotState::failing;  // cannot happen: the source waits for it
        } else {
            r.state = SnapshotState::cloning;
            d.volume_id = l->volume_id;
            d.lineage_id = l->lineage_id;
            d.leaders = r.clone->leaders;
            d.layout = std::move(*l);
        }
        d.snapshots.push_back(std::move(r));
        propose_snapshot(std::move(d), now);
    }

    // Ends clones' cuts: once every clone group is hydrated, or the clone
    // is gone, the cut is aborted on the source (failing), and a clone
    // record that failed goes, giving back a clone it never made.
    auto drive_clones(Time now) -> void {
        Decision d;
        d.kind = Decision::Kind::snapshot;
        for (const auto& [id, r] : _snapshots) {
            if (!r.clone || _proposed_snapshots.contains(id)) {
                continue;
            }
            const auto clone = r.clone->layout.volume_id;
            if (r.state == SnapshotState::cloning &&
                (!_volumes.contains(clone) || hydrated(clone))) {
                auto next = r;
                next.state = SnapshotState::failing;
                d.snapshots.push_back(std::move(next));
            } else if (r.state == SnapshotState::failed) {
                d.snapshots_removed.push_back(id);
                if (const auto p = _pending_new.find(clone); p != _pending_new.end()) {
                    _inventory->release(p->second);
                    _pending_new.erase(p);
                }
            }
        }
        if (!d.snapshots.empty() || !d.snapshots_removed.empty()) {
            propose_snapshot(std::move(d), now);
        }
    }

    // Servers that need the volume's layout without being in it (task
    // 28d): while a clone hydrates, each side's data members get the
    // other's, so the clone's leaders know where to read the cut and the
    // source's leaders know whom to answer.
    [[nodiscard]] auto watchers(const VolumeRecord& rec) const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        const auto data_members = [&](const proto::VolumeLayout& l) {
            for (const auto& g : l.groups) {
                for (const auto& m : g.members) {
                    if (m.kind == proto::MemberKind::data && !is_member(rec, m.server_id) &&
                        std::ranges::find(out, m.server_id) == out.end()) {
                        out.push_back(m.server_id);
                    }
                }
            }
        };
        const auto id = rec.layout.volume_id;
        const auto& src = rec.layout.source;
        if (src && src->kind == proto::LayoutSourceKind::volume_cut && !hydrated(id)) {
            if (const auto s = _volumes.find(src->source_volume); s != _volumes.end()) {
                data_members(s->second.layout);
            }
        }
        for (const auto& [cid, c] : _volumes) {
            const auto& cs = c.layout.source;
            if (cs && cs->kind == proto::LayoutSourceKind::volume_cut && cs->source_volume == id &&
                !hydrated(cid)) {
                data_members(c.layout);
            }
        }
        return out;
    }

    // Sends the volume's current layout to each watcher once per epoch.
    auto publish_watchers(const VolumeRecord& rec) -> void {
        for (const auto server : watchers(rec)) {
            auto& sent = _watch_sent[{rec.layout.volume_id, server}];
            if (sent < rec.layout.epoch) {
                sent = rec.layout.epoch;
                _transport->send_layout(layout_for(rec, server));
            }
        }
    }

    [[nodiscard]] auto latest_completed(std::uint64_t volume) const -> proto::ManifestName {
        const SnapshotRecord* best = nullptr;
        for (const auto& [_, r] : _snapshots) {
            if (r.volume_id == volume && r.state == SnapshotState::completed &&
                (best == nullptr || r.cut_id > best->cut_id)) {
                best = &r;
            }
        }
        return best == nullptr ? proto::ManifestName{} : best->name;
    }

    // An upload or assembly that failed costs each record an attempt; the
    // last one fails the snapshot (its cut is aborted first).
    auto upload_failed(const std::vector<SnapshotRecord>& records, Time now) -> void {
        Decision d;
        d.kind = Decision::Kind::snapshot;
        for (auto r : records) {
            _round_after[{r.cut_id, proto::VolumeOpKind::snapshot_upload}] =
                now + _options.snapshot_retry;
            ++r.attempts;
            if (r.attempts >= std::min<std::uint32_t>(_options.max_upload_attempts, 31)) {
                r.state = SnapshotState::failing;
            }
            d.snapshots.push_back(r);
        }
        if (!d.snapshots.empty()) {
            propose_snapshot(std::move(d), now);
        }
    }

    auto on_outcome(std::uint64_t server, const proto::OpOutcome& o, Time now) -> void {
        const auto cut = o.op_id >> 16U;
        const auto kind = static_cast<proto::VolumeOpKind>((o.op_id >> 5U) & 0x7U);
        if (o.kind != kind) {
            return;
        }
        const RoundKey key{
            cut, kind == proto::VolumeOpKind::clone ? proto::VolumeOpKind::snapshot_prepare : kind};
        const auto it = _rounds.find(key);
        if (it == _rounds.end()) {
            return;
        }
        for (auto& a : it->second.asks) {
            if (a.op_id == o.op_id && a.server == server && !a.answered) {
                a.answered = true;
                a.ok = o.status == proto::OpStatus::ok;
                a.detail = o.detail;
            }
        }
        advance(key, now);
    }

    // Moves a round on once its answers (or its time) are in.
    auto advance(const RoundKey& key, Time now) -> void {
        const auto it = _rounds.find(key);
        if (it == _rounds.end()) {
            return;
        }
        auto& round = it->second;
        const auto [cut, kind] = key;
        const bool all = std::ranges::all_of(round.asks, &Ask::answered);
        const bool refused =
            std::ranges::any_of(round.asks, [](const Ask& a) { return a.answered && !a.ok; });
        switch (kind) {
            case proto::VolumeOpKind::snapshot_prepare:
            case proto::VolumeOpKind::snapshot_commit: {
                const auto limit = kind == proto::VolumeOpKind::snapshot_prepare
                                       ? _options.cut_timeout
                                       : _options.op_timeout;
                const bool late = now - round.started >= limit;
                if (!refused && !late && !all) {
                    return;
                }
                const bool ok = !refused && all && covers(round);
                const auto asks = std::move(round.asks);
                _rounds.erase(it);
                if (!ok) {
                    start_abort(cut, now);
                } else if (kind == proto::VolumeOpKind::snapshot_prepare) {
                    start_commit(cut, asks, now);
                } else {
                    cut_committed(cut, now);
                }
                return;
            }
            case proto::VolumeOpKind::snapshot_abort: {
                for (const auto& a : round.asks) {
                    if (a.answered && a.ok) {
                        _aborted[a.snapshot] |= a.detail;
                    }
                }
                if (!all && now - round.started < _options.op_timeout) {
                    return;
                }
                _rounds.erase(it);
                const auto records =
                    cut_records(cut, {SnapshotState::cutting, SnapshotState::failing});
                const bool done = std::ranges::all_of(records, [&](const SnapshotRecord& r) {
                    const auto full = volume_groups(r.volume_id);
                    const auto a = _aborted.find(r.id);
                    return full != 0 && a != _aborted.end() && (a->second & full) == full;
                });
                if (done) {
                    _abort_rounds.erase(cut);
                    requeue(records, now);
                } else {
                    _round_after[key] = now + _options.snapshot_retry;
                }
                return;
            }
            case proto::VolumeOpKind::snapshot_upload: {
                for (const auto& a : round.asks) {
                    if (a.answered) {
                        _uploaded[a.snapshot] |= a.detail;  // a refusal's `ok` groups are done too
                    }
                }
                std::set<std::uint64_t> in_round;
                for (const auto& a : round.asks) {
                    in_round.insert(a.snapshot);
                }
                std::vector<SnapshotRecord> failed;
                for (const auto id : in_round) {
                    const auto r = _snapshots.find(id);
                    if (r == _snapshots.end() || r->second.state != SnapshotState::uploading ||
                        _proposed_snapshots.contains(id) || _assembling.contains(id)) {
                        continue;
                    }
                    if (uploaded_all(r->second)) {
                        assemble(r->second);
                    } else if (all) {
                        failed.push_back(r->second);
                    }
                }
                if (all) {
                    _rounds.erase(it);
                    upload_failed(failed, now);
                }
                return;
            }
            default:
                _rounds.erase(it);
                return;
        }
    }

    auto drive_snapshots(Time now) -> void {
        // Rounds: an uploader whose group moved to another leader has
        // stopped (it answers stale_epoch, or nothing if it died); the rest
        // are resent until answered (a node replays its outcome).
        std::vector<RoundKey> keys;
        for (auto& [key, round] : _rounds) {
            keys.push_back(key);
            for (auto& a : round.asks) {
                if (a.answered) {
                    continue;
                }
                if (key.second == proto::VolumeOpKind::snapshot_upload && moved(a)) {
                    a.answered = true;
                    a.ok = false;
                    a.detail = 0;
                } else if (now - a.sent >= _options.retry) {
                    send(a, key.second, now);
                }
            }
        }
        for (const auto& key : keys) {
            advance(key, now);
        }
        take_cuts(now);
        // Cuts this controller has no round for: one it found cutting after
        // a restore (or whose round failed) is aborted, an uploading one
        // uploads unless its lineage sweeps, a failing one is aborted.
        std::set<std::uint64_t> cuts;
        for (const auto& [id, r] : _snapshots) {
            if (r.cut_id != 0 && !_proposed_snapshots.contains(id)) {
                cuts.insert(r.cut_id);
            }
        }
        for (const auto cut : cuts) {
            using K = proto::VolumeOpKind;
            const auto due = [&](K kind) {
                const auto a = _round_after.find({cut, kind});
                return a == _round_after.end() || now >= a->second;
            };
            const bool cutting = !_rounds.contains({cut, K::snapshot_prepare}) &&
                                 !_rounds.contains({cut, K::snapshot_commit}) &&
                                 !_taking.contains(cut);
            if (cutting && !_rounds.contains({cut, K::snapshot_abort}) && due(K::snapshot_abort) &&
                !cut_records(cut, {SnapshotState::cutting, SnapshotState::failing}).empty()) {
                _round_after.erase({cut, K::snapshot_abort});
                start_abort(cut, now);
            }
            if (!_rounds.contains({cut, K::snapshot_upload}) && due(K::snapshot_upload)) {
                const auto up = cut_records(cut, {SnapshotState::uploading});
                if (!up.empty() && std::ranges::none_of(up, [&](const SnapshotRecord& r) {
                        return _sweeping.contains(r.lineage_id);
                    })) {
                    _round_after.erase({cut, K::snapshot_upload});
                    start_upload(cut, now);
                }
            }
        }
        drive_clones(now);
        sweep(now);
    }

    // The leader of a group the ask expected `server` to cover has changed.
    [[nodiscard]] auto moved(const Ask& a) const -> bool {
        const auto r = _snapshots.find(a.snapshot);
        if (r == _snapshots.end()) {
            return true;
        }
        const auto v = _volumes.find(r->second.volume_id);
        if (v == _volumes.end()) {
            return true;
        }
        const auto& groups = v->second.layout.groups;
        for (std::size_t g = 0; g < groups.size(); ++g) {
            if ((a.want & (std::uint64_t{1} << g)) != 0) {
                const auto now_leads = leader_of(groups[g].group_id);
                if (now_leads != 0 && now_leads != a.server) {
                    return true;
                }
            }
        }
        return false;
    }

    // Queued sets, oldest first, take a cut once none of their volumes has
    // one and every group has a leader; a set waiting for a volume holds
    // back younger sets on that volume.
    auto take_cuts(Time now) -> void {
        std::map<std::uint64_t, std::vector<SnapshotRecord>> sets;
        for (const auto& [_, r] : _snapshots) {
            if (r.state == SnapshotState::queued) {
                sets[r.set_id].push_back(r);
            }
        }
        std::set<std::uint64_t> busy;  // volumes with a cut, or an older set waiting
        for (const auto& [id, r] : _snapshots) {
            if (r.state == SnapshotState::cutting || r.state == SnapshotState::uploading ||
                r.state == SnapshotState::failing || _proposed_snapshots.contains(id)) {
                busy.insert(r.volume_id);
            }
        }
        for (auto& [set, records] : sets) {
            const auto after = _cut_after.find(set);
            const bool ready = (after == _cut_after.end() || now >= after->second) &&
                               std::ranges::none_of(records,
                                                    [&](const SnapshotRecord& r) {
                                                        return busy.contains(r.volume_id) ||
                                                               _proposed_snapshots.contains(r.id) ||
                                                               migrating(r.volume_id) ||
                                                               !_volumes.contains(r.volume_id);
                                                    }) &&
                               std::ranges::all_of(records, [&](const SnapshotRecord& r) {
                                   const auto& l = _volumes.at(r.volume_id).layout;
                                   return std::ranges::all_of(l.groups, [&](const auto& g) {
                                       return leader_of(g.group_id) != 0;
                                   });
                               });
            for (const auto& r : records) {
                busy.insert(r.volume_id);
            }
            if (!ready) {
                continue;
            }
            const auto cut = std::max(_cut_next, _next_cut);
            _cut_next = cut + 1;
            _cut_after.erase(set);
            Decision d;
            d.kind = Decision::Kind::snapshot;
            d.next_cut_id = cut + 1;
            for (auto r : records) {
                r.state = SnapshotState::cutting;
                r.cut_id = cut;
                d.snapshots.push_back(r);
            }
            _taking.insert(cut);
            propose_snapshot(std::move(d), now);
        }
    }

    // One sweep per lineage, while none of its snapshots uploads.
    auto sweep(Time now) -> void {
        std::set<std::uint64_t> lineages;
        for (const auto& [id, r] : _snapshots) {
            if (r.state == SnapshotState::deleting && !_proposed_snapshots.contains(id)) {
                lineages.insert(r.lineage_id);
            }
        }
        for (const auto lineage : _stored) {
            if (!has_volume(lineage) && !has_snapshot(lineage)) {
                lineages.insert(lineage);  // what is left of it in the store goes
            }
        }
        for (const auto lineage : lineages) {
            const auto after = _sweep_after.find(lineage);
            if (_sweeping.contains(lineage) || _proposed_lineages.contains(lineage) ||
                (after != _sweep_after.end() && now < after->second)) {
                continue;
            }
            bool blocked = false;
            SweepRequest req;
            req.lineage_id = lineage;
            req.store_id = _options.snapshot_store;
            std::vector<std::uint64_t> covered;
            for (const auto& [id, r] : _snapshots) {
                if (r.lineage_id != lineage) {
                    continue;
                }
                if (r.state == SnapshotState::uploading || _proposed_snapshots.contains(id)) {
                    blocked = true;
                    break;
                }
                if (r.state == SnapshotState::deleting) {
                    covered.push_back(id);
                    if (r.name != proto::ManifestName{}) {
                        req.remove.push_back(r.name);
                    }
                } else if (r.state == SnapshotState::completed) {
                    req.keep.push_back(r.name);
                }
            }
            if (blocked) {
                continue;
            }
            for (const auto& [vid, rec] : _volumes) {
                if (rec.layout.lineage_id == lineage) {
                    const auto f = _part_floors.find(vid);
                    req.floors.emplace_back(vid, f == _part_floors.end() ? 0 : f->second);
                }
            }
            _sweep_after.erase(lineage);
            _sweeping[lineage] = std::move(covered);
            _transport->sweep_lineage(req);
        }
    }

    auto export_snapshots(ControllerState& s) const -> void {
        for (const auto& [_, r] : _snapshots) {
            s.snapshots.push_back(r);
        }
        s.next_cut_id = _next_cut;
        s.part_floors.assign(_part_floors.begin(), _part_floors.end());
        s.stored.assign(_stored.begin(), _stored.end());
    }

    auto restore_snapshots(const ControllerState& s) -> void {
        _snapshots.clear();
        for (const auto& r : s.snapshots) {
            _snapshots[r.id] = r;
        }
        _next_cut = std::max<std::uint64_t>(s.next_cut_id, 1);
        _cut_next = _next_cut;
        _part_floors = {s.part_floors.begin(), s.part_floors.end()};
        _stored = {s.stored.begin(), s.stored.end()};
        _proposed_snapshots.clear();
        _proposed_lineages.clear();
        _taking.clear();
        _rounds.clear();
        _round_after.clear();
        _abort_rounds.clear();
        _aborted.clear();
        _uploaded.clear();
        _assembling.clear();
        _sweeping.clear();
        _sweep_after.clear();
        _cut_after.clear();
        _progress.clear();
    }

    Transport* _transport;
    Inventory* _inventory;
    Options _options;
    std::map<std::uint64_t, VolumeRecord> _volumes;
    std::map<std::uint64_t, Placement> _pending_new;  // placed, first layout not committed
    std::map<std::uint64_t, proto::LayoutSource> _pending_sources;  // of those, restores
    std::set<std::uint64_t> _proposed;  // volumes with a decision in flight
    std::set<std::uint64_t> _hydrated;  // sourced volumes seen hydrated
    std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t>
        _watch_sent;  // (volume, watcher) -> epoch sent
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
    // Snapshots, committed.
    std::map<std::uint64_t, SnapshotRecord> _snapshots;
    std::uint64_t _next_cut{1};
    std::map<std::uint64_t, std::uint64_t> _part_floors;  // volume -> cut
    std::set<std::uint64_t> _stored;                      // lineages
    // Snapshots, soft (a new leader starts over from the committed records).
    std::set<std::uint64_t> _proposed_snapshots;  // records in a decision in flight
    std::set<std::uint64_t> _proposed_lineages;   // stored flags in a decision in flight
    std::uint64_t _cut_next{1};                   // the next cut ID to take
    std::set<std::uint64_t> _taking;              // cuts proposed by this controller
    std::map<RoundKey, Round> _rounds;
    std::map<RoundKey, Time> _round_after;                 // back-off before the next round
    std::map<std::uint64_t, std::uint32_t> _abort_rounds;  // cut -> abort rounds sent
    std::map<std::uint64_t, std::uint64_t> _aborted;       // snapshot -> groups that ended the cut
    std::map<std::uint64_t, std::uint64_t> _uploaded;      // snapshot -> groups done
    std::set<std::uint64_t> _assembling;
    std::map<std::uint64_t, std::vector<std::uint64_t>> _sweeping;  // lineage -> records covered
    std::map<std::uint64_t, Time> _sweep_after;
    std::map<std::uint64_t, Time> _cut_after;  // set -> back-off after a failed cut
    // (volume, cut, server) -> (chunks done, chunks total), as reported.
    std::map<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>,
             std::pair<std::uint64_t, std::uint64_t>>
        _progress;
    // Recovery mode (task 12b): the leader's, not committed.
    RecoveryMode _recovery{_options.recovery};
    std::uint64_t _recovery_entries{0};
    std::size_t _recovery_held{0};
    std::vector<std::uint64_t> _recovery_last_silent;
    std::vector<RecoveryEvent> _recovery_events;
};

}  // namespace kythira::khold::controller
