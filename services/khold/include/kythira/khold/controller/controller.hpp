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
// Not here yet (tasks 13 and 15): khold_testctl, mirror migrations.

#include <kythira/khold/controller/placement.hpp>
#include <kythira/khold/khold_proto.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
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

// What the controller wants committed before it acts.
struct Decision {
    enum class Kind : std::uint8_t {
        layout,         // the volume's next layout (a new volume at epoch 1)
        delete_volume,  // the volume and its reservations go
        erase_lineage,  // the lineage's key is destroyed; its IDs never return
        drain,          // server_id takes nothing new; its replicas move off
        undrain,        // server_id takes placements again
        server_lost,    // the operator declared server_id lost: replace at once
    };
    Kind kind{Kind::layout};
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t server_id{0};  // drain, undrain, server_lost
    std::optional<proto::VolumeLayout> layout;
    // Per group, the preferred leader (its leader budget is reserved there).
    std::vector<std::uint64_t> leaders;
    // A new attachment's key, sent before the layout naming it.
    std::optional<KeyGrant> grant;
    // Replicas this layout replaces.
    std::vector<Retiring> retiring;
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
    std::vector<VolumeRecord> volumes;    // ascending volume_id
    std::vector<std::uint64_t> erased;    // ascending lineage IDs
    std::vector<std::uint64_t> draining;  // ascending server IDs
    std::vector<std::uint64_t> lost;      // ascending server IDs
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
        propose(d, now);
        return {};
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
        }
    }

    // A proposal the host could not commit (it lost leadership, say): the
    // controller forgets it, as a new leader would never have seen it.
    auto abandoned(const Decision& d) -> void {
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
            _inventory->set_server(std::move(s));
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
        for (auto& [id, rec] : _volumes) {
            if (complete(rec, rec.layout.epoch)) {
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
    [[nodiscard]] auto server_health(std::uint64_t server, Time now) const -> ServerHealth {
        if (_lost.contains(server)) {
            return ServerHealth::lost;
        }
        if (_draining.contains(server)) {
            return ServerHealth::draining;
        }
        const auto it = _heard.find(server);
        const auto since = it != _heard.end() ? it->second : _started.value_or(now);
        return now - since >= _options.silent_after ? ServerHealth::unreachable_from_controller
                                                    : ServerHealth::ok;
    }
    // Rebuilds under way: replicas leaving for replacements not yet in sync.
    [[nodiscard]] auto rebuilding() const -> std::size_t {
        std::size_t n = 0;
        for (const auto& [_, rec] : _volumes) {
            n += rec.retiring.size();
        }
        return n;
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
        _requested.clear();
        for (const auto& rec : s.volumes) {
            _volumes[rec.layout.volume_id] = rec;
            reserve_all(rec);
        }
        _erased = s.erased;
        const auto old = _draining;
        const auto old_lost = _lost;
        _draining = {s.draining.begin(), s.draining.end()};
        _lost = {s.lost.begin(), s.lost.end()};
        for (const auto id : old) {
            refresh_accepts(id);
        }
        for (const auto id : old_lost) {
            refresh_accepts(id);
        }
        for (const auto id : _draining) {
            refresh_accepts(id);
        }
        for (const auto id : _lost) {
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
        Decision d;
        d.kind = kind;
        d.server_id = server;
        _transport->propose(d);
        return {};
    }

    auto refresh_accepts(std::uint64_t server) -> void {
        const auto* known = _inventory->server(server);
        if (known == nullptr) {
            return;
        }
        const bool accepts = !_draining.contains(server) && !_lost.contains(server);
        if (known->accepts != accepts) {
            auto s = *known;
            s.accepts = accepts;
            _inventory->set_server(std::move(s));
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
        const bool last = std::ranges::none_of(
            _volumes, [&](const auto& kv) { return kv.second.layout.lineage_id == lineage; });
        if (last && !std::ranges::binary_search(_erased, lineage)) {
            Decision e;
            e.kind = Decision::Kind::erase_lineage;
            e.lineage_id = lineage;
            _transport->propose(e);
        }
    }

    // Members by group order, then attachment servers; each once.
    [[nodiscard]] static auto recipients(const VolumeRecord& rec) -> std::vector<std::uint64_t> {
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
        return out;
    }

    auto publish(const VolumeRecord& rec, Time now) -> void {
        _published[rec.layout.volume_id] = now;
        for (const auto server : recipients(rec)) {
            if (is_member(rec, server) && applied(rec, server) >= rec.layout.epoch) {
                continue;
            }
            _transport->send_layout(layout_for(rec, server));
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

    Transport* _transport;
    Inventory* _inventory;
    Options _options;
    std::map<std::uint64_t, VolumeRecord> _volumes;
    std::map<std::uint64_t, Placement> _pending_new;  // placed, first layout not committed
    std::set<std::uint64_t> _proposed;                // volumes with a decision in flight
    std::vector<std::uint64_t> _erased;
    std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t> _applied;  // (group, server)
    std::map<std::uint64_t, Time> _published;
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
    std::set<std::uint64_t> _lost;
};

}  // namespace kythira::khold::controller
