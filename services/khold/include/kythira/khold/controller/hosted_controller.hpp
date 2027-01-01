// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold_controller on a volume group's Raft leader, its decisions
// committed before they take effect (task 21, Requirements 18.1-18.3; the
// ec2-compatible-api design "The volume master runs on the volume group's
// leader").
//
// The EC2 module's data layer runs antikythera's hold volume master on
// each volume group's leader; for the volume classes the operator gives
// khold, it runs this beside it. The EC2 module reaches it only through
// the core concept raft/block_volume_backend.hpp (modules may not include
// each other): the daemon that composes both constructs a
// hosted_controller with the group's commit and read functions for
// khold's record space and hands it to the EC2 module's router.
//
// ### Decisions before actions (Requirement 18.2)
//
// The controller's transport is a buffer. After every call this host
// commits, in order, every Decision the call proposed (each committed()
// may propose more), exports the controller's state and the registered
// servers as records (controller_records.hpp), diffs them against what the
// group has committed and proposes the difference as one batch
// (raft/committed_records.hpp). Only once the batch committed does
// anything the controller sent leave the buffer: layouts to sign and
// send, volume keys, deletions, key destruction, migration changes. If
// the batch fails, times out or is refused as stale, the buffer is
// dropped and the controller is rebuilt from what the group has
// committed, so nothing the log does not hold ever leaves the leader and
// nothing it holds is forgotten (tick() resends every layout a member has
// not reported applied).
//
// A call that decided nothing (a report, a tick that only resent layouts)
// commits nothing and releases at once.
//
// ### Snapshots (task 27f)
//
// Snapshot ops, manifest assemblies and lineage sweeps wait in the buffer
// like layouts: a cut's prepare leaves only once its cut ID is committed.
// The host answers assemblies and sweeps through call() (the controller's
// manifest_assembled and lineage_swept), and op outcomes and snapshot
// progress arrive as reports.
//
// ### The EC2 module's snapshots (ec2-compatible-api task 12)
//
// create_snapshots, delete_snapshot and snapshot_condition answer the
// backend concept's snapshot calls from the controller's snapshot records,
// and a spec's source becomes the controller's VolumeSource (a copy is a
// clone). A copy is only a cut record on its source until the cut is
// taken; its condition reads creating and hydrating meanwhile. A deleted
// snapshot reads `deleting` until its lineage's sweep drops the record,
// after which delete_snapshot answers `unknown_snapshot`, the EC2
// module's sign that the data is gone.
//
// ### No leases (design "Layouts, authority and fencing")
//
// khold's stripe groups elect their own leaders, so the controller grants
// no read leases and a new leader has no lease to wait out: the EC2
// module's lease path serves hold volumes only. A volume's condition
// reports it serving once every stripe group has reported a leader.
//
// ### Servers
//
// The inventory is rebuilt on every new leader from the registered servers
// (add_server, committed like any decision); capacity reports refresh the
// measured use and IOPS in the leader's memory only, so a report never
// commits anything.
//
// The leader must have applied everything committed before
// take_leadership (Raft's no-op of the new term).

#include <kythira/khold/controller/controller.hpp>
#include <kythira/khold/controller/controller_records.hpp>
#include <kythira/khold/controller/placement.hpp>
#include <kythira/khold/khold_proto.hpp>

#include <raft/block_volume_backend.hpp>
#include <raft/committed_records.hpp>

#include "proto/report.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::khold::controller {

enum class HostedFailureKind : std::uint8_t {
    refused,        // the controller refused the call (`error`)
    not_leader,     // no controller here: not leading, or stepped down
    not_committed,  // decided, but the commit failed; the decision is unknown
};

struct HostedFailure {
    HostedFailureKind kind{HostedFailureKind::refused};
    std::optional<Error> error;  // refused by the controller
    // refused by the inventory (add_server)
    std::optional<InventoryError> inventory;

    [[nodiscard]] static auto of(HostedFailureKind k) -> HostedFailure {
        return {.kind = k, .error = std::nullopt, .inventory = std::nullopt};
    }
    [[nodiscard]] static auto refused(Error e) -> HostedFailure {
        return {.kind = HostedFailureKind::refused, .error = e, .inventory = std::nullopt};
    }
    [[nodiscard]] static auto refused(InventoryError e) -> HostedFailure {
        return {.kind = HostedFailureKind::refused, .error = std::nullopt, .inventory = e};
    }
};

// khold_controller as one volume group's leader runs it.
class HostedController final : public kythira::hosted_block_volume_backend {
public:
    using clock = std::function<time()>;

    // `sink` gets what the controller sends once its decisions committed;
    // `commit` and `read` reach khold's record space in the group; `now`
    // is the leader's monotonic clock, for the backend calls, which carry
    // no time of their own.
    HostedController(Transport& sink, kythira::record_commit commit, kythira::record_read read,
                     clock now, Options options = {}, PoolPolicy pool = {}, WidthPolicy width = {})
        : _sink{&sink},
          _commit{std::move(commit)},
          _read{std::move(read)},
          _clock{std::move(now)},
          _options{options},
          _pool{pool},
          _width{width} {}

    HostedController(const HostedController&) = delete;
    auto operator=(const HostedController&) -> HostedController& = delete;
    HostedController(HostedController&&) = delete;
    auto operator=(HostedController&&) -> HostedController& = delete;
    ~HostedController() override = default;

    // ---- leadership ------------------------------------------------------

    auto take_leadership(time now) -> bool override { return rebuild(now); }
    auto step_down() -> void override {
        _controller.reset();
        _inventory.reset();
        _buffer.clear();
    }
    [[nodiscard]] auto leading() const -> bool override { return _controller.has_value(); }
    // The controller, for queries (`volume`, `attached`, `drained`...).
    // Null when not leading.
    [[nodiscard]] auto controller() const noexcept -> const Controller* {
        return _controller ? &*_controller : nullptr;
    }
    [[nodiscard]] auto inventory() const noexcept -> const Inventory* {
        return _inventory ? &*_inventory : nullptr;
    }
    [[nodiscard]] auto committed_version() const noexcept -> std::uint64_t {
        return _committed._version;
    }

    // ---- inputs ------------------------------------------------------------

    auto tick(time now) -> void override {
        (void)run(now, [&](Controller& c) {
            c.tick(now);
            return std::expected<void, Error>{};
        });
    }

    // Group status, group faults, capacity, op outcomes and snapshot
    // progress go to the controller; every other report kind, and one that
    // does not decode, is not khold's.
    auto on_report(std::span<const std::byte> bytes, time now) -> void override {
        auto report = proto::decode_report(bytes);
        if (!report) {
            return;
        }
        on_report(*report, now);
    }
    auto on_report(const proto::Report& report, time now) -> void {
        if (!std::holds_alternative<proto::GroupStatus>(report.body) &&
            !std::holds_alternative<proto::GroupFault>(report.body) &&
            !std::holds_alternative<proto::Capacity>(report.body) &&
            !std::holds_alternative<proto::OpOutcome>(report.body) &&
            !std::holds_alternative<proto::SnapshotProgress>(report.body)) {
            return;
        }
        (void)run(now, [&](Controller& c) {
            c.on_report(report, now);
            return std::expected<void, Error>{};
        });
    }

    // ---- calls (each committed before what it sends is released) ----------

    // Registers a storage server (or re-registers it with new identity or
    // drives); placement uses it from then on.
    auto add_server(const StorageServer& server, time now) -> std::expected<void, HostedFailure> {
        if (!_controller) {
            return std::unexpected(HostedFailure::of(HostedFailureKind::not_leader));
        }
        auto registered = server;
        registered.accepts = true;  // as registered; the controller's state decides
        auto live = registered;
        const auto health = _controller->server_health(server.server_id, now);
        live.accepts =
            health == ServerHealth::ok || health == ServerHealth::unreachable_from_controller;
        if (auto ok = _inventory->set_server(live); !ok) {
            return std::unexpected(HostedFailure::refused(ok.error()));
        }
        // What is committed is what the inventory kept: a registration
        // without a host or failure domains (a restarted helm's, see
        // Inventory::set_server) keeps the known ones in the records too,
        // or the next controller leader would rebuild with the host blank.
        if (const auto* kept = _inventory->server(registered.server_id)) {
            registered.host_id = kept->host_id;
            registered.rack = kept->rack;
            registered.spine = kept->spine;
            registered.power = kept->power;
        }
        _servers[registered.server_id] = registered;
        if (!settle(now)) {
            return std::unexpected(failed());
        }
        return {};
    }

    // Any other controller call (drain, declare_lost, cordon, move_replica,
    // start_migration, copy_progress...), committed the same way.
    template<typename F>
    auto call(time now, F&& f)
        -> std::expected<typename std::invoke_result_t<F, Controller&>::value_type, HostedFailure> {
        return run(now, std::forward<F>(f));
    }

    // ---- the EC2 module's backend (raft/block_volume_backend.hpp) ----------

    auto create(const kythira::block_volume_spec& s) -> kythira::block_volume_refusal override {
        const auto blocks = khold_blocks(s._capacity_blocks);
        if (!blocks) {
            return kythira::block_volume_refusal::other;
        }
        VolumeSpec spec;
        spec.volume_id = s._id;
        spec.lineage_id = s._lineage;
        spec.capacity_blocks = *blocks;
        spec.block_size = proto::block_size_4096;
        spec.volume_class = class_of(s);
        spec.multi_attach = s._multi_attach;
        if (s._source) {
            spec.source = source_of(*s._source);
        }
        auto r = run(now_of(), [&](Controller& c) { return c.create_volume(spec, _now); });
        if (!r && r.error().error == Error::duplicate_volume) {
            // A retry of a create that committed: done if it is the same
            // one. A copy is a clone cut on its source until the cut is
            // taken, and only then a volume.
            const auto* v = find(s._id);
            const auto* cut = planned_clone(s._id);
            const bool same =
                v != nullptr ? v->layout.lineage_id == s._lineage
                             : cut != nullptr && cut->lineage_id == s._lineage && s._source &&
                                   s._source->_kind == kythira::block_volume_source::kind::copy &&
                                   cut->volume_id == s._source->_id;
            return same ? kythira::block_volume_refusal::none
                        : kythira::block_volume_refusal::other;
        }
        return source_refusal(r);
    }

    auto destroy(std::uint64_t id) -> kythira::block_volume_refusal override {
        return refusal(run(now_of(), [&](Controller& c) { return c.delete_volume(id, _now); }));
    }

    // Grows, then sets the QoS: each a committed call, so a failure between
    // them leaves a valid volume and a retry repeats only what is left. The
    // replica count and multi-attach are fixed at create: khold changes
    // them only by a mirror migration to a new volume.
    auto modify(const kythira::block_volume_spec& s) -> kythira::block_volume_refusal override {
        const auto* v = find(s._id);
        if (v == nullptr) {
            return leading() ? kythira::block_volume_refusal::unknown
                             : kythira::block_volume_refusal::unavailable;
        }
        if (s._multi_attach != ((v->layout.flags & proto::layout_flags::multi_attach) != 0) ||
            s._provisioned != provisioned(*v)) {
            return kythira::block_volume_refusal::other;
        }
        const auto blocks = khold_blocks(s._capacity_blocks);
        if (!blocks) {
            return kythira::block_volume_refusal::other;
        }
        if (*blocks != v->layout.capacity_blocks) {
            if (const auto r = refusal(
                    run(now_of(), [&](Controller& c) { return c.resize(s._id, *blocks, _now); }));
                r != kythira::block_volume_refusal::none) {
                return r;
            }
        }
        v = find(s._id);
        if (v == nullptr) {
            return kythira::block_volume_refusal::unavailable;
        }
        if (s._iops != v->layout.qos.iops || s._mib_per_s != v->layout.qos.mib_per_s) {
            auto qos = v->layout.qos;  // bursts at least the new limits
            qos.iops = s._iops;
            qos.mib_per_s = s._mib_per_s;
            qos.burst_iops = std::max(qos.burst_iops, qos.iops);
            qos.burst_mib = std::max(qos.burst_mib, qos.mib_per_s);
            return refusal(
                run(now_of(), [&](Controller& c) { return c.set_qos(s._id, qos, _now); }));
        }
        return kythira::block_volume_refusal::none;
    }

    // khold never suspends a volume's I/O for a failover (its groups elect
    // leaders themselves), so there is nothing to resume.
    auto enable_io(std::uint64_t id) -> kythira::block_volume_refusal override {
        if (find(id) != nullptr) {
            return kythira::block_volume_refusal::none;
        }
        return leading() ? kythira::block_volume_refusal::unknown
                         : kythira::block_volume_refusal::unavailable;
    }

    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<kythira::block_volume_condition> override {
        const auto* v = find(id);
        if (v == nullptr) {
            if (const auto* cut = planned_clone(id); cut != nullptr) {
                // A copy whose cut on its source is not taken yet: it has
                // no groups, so it is creating and nothing is copied.
                kythira::block_volume_condition c;
                c._members = 0;
                c._capacity_blocks = ebs_blocks(cut->clone->layout.capacity_blocks);
                c._hydrating = true;
                c._creating = true;
                return c;
            }
            return std::nullopt;
        }
        const auto h = _controller->volume_health(id);
        kythira::block_volume_condition c;
        c._members = h->members;
        c._reported = h->reported;
        c._in_sync = h->min_in_sync_data;
        c._replicas = h->data_replicas;
        c._attachments = v->layout.attachments.size();
        c._capacity_blocks = ebs_blocks(v->layout.capacity_blocks);
        c._serving = h->groups != 0 && h->led == h->groups;
        c._io_suspended = (v->layout.flags & proto::layout_flags::io_suspended) != 0;
        c._impaired = (v->layout.flags & proto::layout_flags::impaired) != 0;
        c._hydrating = h->sourced && !h->hydrated;
        c._creating = h->creating;
        return c;
    }

    // A snapshot of each volume at one cut (the controller cuts a set
    // together). A retry of a set that committed is done if every
    // snapshot names the same volume.
    auto create_snapshots(std::span<const kythira::block_snapshot_spec> specs)
        -> kythira::block_volume_refusal override {
        std::vector<SnapshotSpec> set;
        set.reserve(specs.size());
        for (const auto& s : specs) {
            set.push_back({.snapshot_id = s._id, .volume_id = s._volume});
        }
        auto r = run(now_of(), [&](Controller& c) { return c.create_snapshots(set, _now); });
        if (!r && r.error().error == Error::duplicate_snapshot) {
            const bool same = std::ranges::all_of(specs, [&](const auto& s) {
                const auto* rec = _controller->snapshot(s._id);
                return rec != nullptr && rec->volume_id == s._volume;
            });
            return same ? kythira::block_volume_refusal::none
                        : kythira::block_volume_refusal::other;
        }
        if (!r && r.error().kind == HostedFailureKind::refused && r.error().error) {
            switch (*r.error().error) {
                case Error::hydrating:  // restored, and not all of it is there yet
                case Error::migrating:
                case Error::pending:
                case Error::snapshotting:
                    return kythira::block_volume_refusal::busy;
                case Error::unknown_volume:
                    return kythira::block_volume_refusal::unknown;
                default:
                    return kythira::block_volume_refusal::other;
            }
        }
        return refusal(r);
    }

    // A completed or failed snapshot goes with its lineage's next sweep,
    // and its record with it: `unknown_snapshot` from then on, which is
    // when the EC2 module forgets its own record. Asked again while the
    // sweep is pending, it is still being deleted (none).
    auto delete_snapshot(std::uint64_t id) -> kythira::block_volume_refusal override {
        auto r = run(now_of(), [&](Controller& c) { return c.delete_snapshot(id, _now); });
        if (r || r.error().kind != HostedFailureKind::refused || !r.error().error) {
            return refusal(r);
        }
        switch (*r.error().error) {
            case Error::unknown_snapshot:
                return kythira::block_volume_refusal::unknown_snapshot;
            case Error::bad_state:  // deleting already
                return kythira::block_volume_refusal::none;
            case Error::snapshotting:  // its cut or upload is under way
            case Error::hydrating:     // a volume restored from it still reads it
            case Error::pending:
                return kythira::block_volume_refusal::snapshot_busy;
            default:
                return kythira::block_volume_refusal::other;
        }
    }

    [[nodiscard]] auto snapshot_condition(std::uint64_t id) const
        -> std::optional<kythira::block_snapshot_condition> override {
        if (!_controller || (id & clone_record_bit) != 0) {
            return std::nullopt;  // a clone's cut is no snapshot of the API's
        }
        const auto* r = _controller->snapshot(id);
        if (r == nullptr) {
            return std::nullopt;
        }
        using st = kythira::block_snapshot_state;
        kythira::block_snapshot_condition c;
        switch (r->state) {
            case SnapshotState::queued:
            case SnapshotState::cutting:
            case SnapshotState::uploading:
            case SnapshotState::cloning:
                c._state = st::pending;
                break;
            case SnapshotState::failing:
            case SnapshotState::failed:
                c._state = st::failed;
                break;
            case SnapshotState::completed:
                c._state = st::completed;
                break;
            case SnapshotState::deleting:
                c._state = st::deleting;
                break;
        }
        c._volume = r->volume_id;
        c._lineage = r->lineage_id;
        const auto [stored, pending] = _controller->snapshot_progress(id);
        c._stored = stored;
        c._pending = pending;
        return c;
    }

    // The controller's source for the API's.
    [[nodiscard]] static auto source_of(const kythira::block_volume_source& s) -> VolumeSource {
        using k = kythira::block_volume_source::kind;
        VolumeSource v;
        switch (s._kind) {
            case k::snapshot:
                v.kind = VolumeSource::Kind::snapshot;
                v.snapshot_id = s._id;
                break;
            case k::image:
                v.kind = VolumeSource::Kind::image;
                v.store_id = s._store;
                v.manifest_name = s._manifest;
                v.chunk_shift = s._chunk_shift;
                break;
            case k::copy:
                v.kind = VolumeSource::Kind::clone;
                v.source_volume = s._id;
                break;
        }
        v.fast = s._fast;
        v.hydrate_mib_per_s = s._hydrate_mib_per_s;
        return v;
    }

    // A create's refusal, with what its source adds: a snapshot the
    // controller does not have, one not completed, a source volume that
    // is still moving or hydrating.
    [[nodiscard]] static auto source_refusal(const std::expected<void, HostedFailure>& r)
        -> kythira::block_volume_refusal {
        if (!r && r.error().kind == HostedFailureKind::refused && r.error().error) {
            switch (*r.error().error) {
                case Error::unknown_snapshot:
                    return kythira::block_volume_refusal::unknown_snapshot;
                case Error::bad_state:
                    return kythira::block_volume_refusal::snapshot_busy;
                case Error::hydrating:
                    return kythira::block_volume_refusal::busy;
                default:
                    break;
            }
        }
        return refusal(r);
    }

    // The class a spec asks for, with its QoS.
    [[nodiscard]] static auto class_of(const kythira::block_volume_spec& s) -> VolumeClass {
        auto c = s._provisioned ? provisioned_class() : general_class();
        c.iops = s._iops;
        c.mib_per_s = s._mib_per_s;
        return c;
    }
    // EBS's 512-byte blocks as khold's 4096-byte ones (exact, or nothing).
    [[nodiscard]] static auto khold_blocks(std::uint64_t ebs) -> std::optional<std::uint64_t> {
        constexpr auto per = proto::block_size_4096 / kythira::k_block_volume_block_size;
        if (ebs == 0 || ebs % per != 0) {
            return std::nullopt;
        }
        return ebs / per;
    }
    [[nodiscard]] static auto ebs_blocks(std::uint64_t khold) -> std::uint64_t {
        return khold * (proto::block_size_4096 / kythira::k_block_volume_block_size);
    }

    [[nodiscard]] static auto refusal(const std::expected<void, HostedFailure>& r)
        -> kythira::block_volume_refusal {
        using kythira::block_volume_refusal;
        if (r) {
            return block_volume_refusal::none;
        }
        if (r.error().kind != HostedFailureKind::refused || !r.error().error) {
            return block_volume_refusal::unavailable;
        }
        switch (*r.error().error) {
            case Error::placement:
            case Error::no_space:
                return block_volume_refusal::no_placement;
            case Error::attached:
                return block_volume_refusal::attached;
            case Error::unknown_volume:
                return block_volume_refusal::unknown;
            case Error::pending:
            case Error::migrating:
                return block_volume_refusal::busy;
            case Error::shrink:
                return block_volume_refusal::shrink;
            default:
                return block_volume_refusal::other;
        }
    }

private:
    using output = std::variant<proto::VolumeLayout, std::pair<std::uint64_t, std::uint64_t>,
                                KeyGrant, std::uint64_t, std::pair<MigrationRecord, bool>,
                                proto::VolumeOp, AssembleRequest, SweepRequest>;

    // The controller's transport: decisions wait to be committed, the rest
    // until the decisions behind it are.
    class Buffer final : public Transport {
    public:
        auto propose(const Decision& d) -> void override { proposed.push_back(d); }
        auto send_layout(const proto::VolumeLayout& layout) -> void override {
            out.emplace_back(layout);
        }
        auto send_volume_deleted(std::uint64_t server, std::uint64_t volume) -> void override {
            out.emplace_back(std::pair{server, volume});
        }
        auto send_volume_key(const KeyGrant& grant) -> void override { out.emplace_back(grant); }
        auto destroy_lineage_key(std::uint64_t lineage) -> void override {
            out.emplace_back(lineage);
        }
        auto migration_changed(const MigrationRecord& m, bool done) -> void override {
            out.emplace_back(std::pair{m, done});
        }
        auto send_volume_op(const proto::VolumeOp& op) -> void override { out.emplace_back(op); }
        auto assemble_manifest(const AssembleRequest& r) -> void override { out.emplace_back(r); }
        auto sweep_lineage(const SweepRequest& r) -> void override { out.emplace_back(r); }
        auto clear() -> void {
            proposed.clear();
            out.clear();
        }

        std::deque<Decision> proposed;
        std::vector<output> out;
    };

    [[nodiscard]] auto now_of() const -> time { return _clock(); }

    [[nodiscard]] auto find(std::uint64_t id) const -> const VolumeRecord* {
        return _controller ? _controller->volume(id) : nullptr;
    }
    // The cut record of a copy that is not a volume yet.
    [[nodiscard]] auto planned_clone(std::uint64_t id) const -> const SnapshotRecord* {
        if (!_controller || (id & clone_record_bit) != 0) {
            return nullptr;
        }
        const auto* r = _controller->snapshot(clone_record_id(id));
        return r != nullptr && r->clone && r->clone->layout.volume_id == id ? r : nullptr;
    }
    // provisioned_class() has no witnesses, general_class() one per group.
    [[nodiscard]] static auto provisioned(const VolumeRecord& v) -> bool {
        return !v.layout.groups.empty() &&
               std::ranges::none_of(v.layout.groups.front().members, [](const auto& m) {
                   return m.kind == proto::MemberKind::witness;
               });
    }

    [[nodiscard]] auto failed() const -> HostedFailure {
        return HostedFailure::of(_controller ? HostedFailureKind::not_committed
                                             : HostedFailureKind::not_leader);
    }

    template<typename F>
    auto run(time now, F&& f)
        -> std::expected<typename std::invoke_result_t<F, Controller&>::value_type, HostedFailure> {
        using value = typename std::invoke_result_t<F, Controller&>::value_type;
        _now = now;
        if (!_controller) {
            return std::unexpected(HostedFailure::of(HostedFailureKind::not_leader));
        }
        auto result = f(*_controller);
        if (!settle(now)) {
            return std::unexpected(failed());
        }
        if (!result) {
            return std::unexpected(HostedFailure::refused(result.error()));
        }
        if constexpr (std::is_void_v<value>) {
            return {};
        } else {
            return *result;
        }
    }

    // Commits what the last call decided, then releases what it sent; or
    // drops it and rebuilds from the committed records. False when the
    // call's decisions did not commit.
    auto settle(time now) -> bool {
        // Acting on a decision can propose the next (a migration's step):
        // commit them all, in order, as one batch.
        while (!_buffer.proposed.empty()) {
            const auto d = std::move(_buffer.proposed.front());
            _buffer.proposed.pop_front();
            _controller->committed(d, now);
        }
        HostedState state;
        for (const auto& [_, s] : _servers) {
            state.servers.push_back(s);
        }
        state.controller = _controller->export_state();
        auto records = hosted_records(state);
        if (!records) {
            step_down();  // a layout its own encoder refuses
            return false;
        }
        if (auto batch = kythira::diff_records(_committed, *records, now.count())) {
            const auto answer = _commit(*batch);
            if (!answer || *answer != kythira::record_status::ok) {
                _buffer.clear();
                rebuild(now);
                return false;
            }
            _committed._records = std::move(*records);
            _committed._taken = batch->_taken;
            ++_committed._version;
        }
        release();
        return true;
    }

    auto release() -> void {
        auto out = std::move(_buffer.out);
        _buffer.out.clear();
        for (auto& o : out) {
            if (auto* l = std::get_if<proto::VolumeLayout>(&o)) {
                _sink->send_layout(*l);
            } else if (auto* d = std::get_if<std::pair<std::uint64_t, std::uint64_t>>(&o)) {
                _sink->send_volume_deleted(d->first, d->second);
            } else if (auto* k = std::get_if<KeyGrant>(&o)) {
                _sink->send_volume_key(*k);
            } else if (auto* lineage = std::get_if<std::uint64_t>(&o)) {
                _sink->destroy_lineage_key(*lineage);
            } else if (auto* m = std::get_if<std::pair<MigrationRecord, bool>>(&o)) {
                _sink->migration_changed(m->first, m->second);
            } else if (auto* op = std::get_if<proto::VolumeOp>(&o)) {
                _sink->send_volume_op(*op);
            } else if (auto* a = std::get_if<AssembleRequest>(&o)) {
                _sink->assemble_manifest(*a);
            } else if (auto* w = std::get_if<SweepRequest>(&o)) {
                _sink->sweep_lineage(*w);
            }
        }
    }

    auto rebuild(time now) -> bool {
        _now = now;
        step_down();
        auto view = _read();
        if (!view) {
            return false;
        }
        auto state = hosted_state_of(view->_records);
        if (!state) {
            return false;
        }
        _inventory.emplace(_pool, _width);
        _servers.clear();
        for (const auto& s : state->servers) {
            if (!_inventory->set_server(s)) {
                _inventory.reset();
                return false;
            }
            _servers[s.server_id] = s;
        }
        _controller.emplace(_buffer, *_inventory, _options);
        _controller->restore(state->controller);
        _committed = std::move(*view);
        return true;
    }

    Transport* _sink;
    kythira::record_commit _commit;
    kythira::record_read _read;
    clock _clock;
    Options _options;
    PoolPolicy _pool;
    WidthPolicy _width;
    Buffer _buffer;
    std::optional<Inventory> _inventory;
    std::map<std::uint64_t, StorageServer> _servers;  // as registered
    std::optional<Controller> _controller;
    kythira::record_view _committed;
    time _now{0};
};

}  // namespace kythira::khold::controller
