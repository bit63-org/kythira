// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One khold stripe group on one member (.kiro/specs/khold-block-service/
// task 7; design "The log carries descriptors", "Commit rule and lagging
// replicas", "Reads, leases and hibernation", "Layouts, authority and
// fencing"; Requirements 2.5, 2.6, 6.2-6.6, 8.1-8.3 and 13.1).
//
// StripeGroup is what a member keeps for its group between the Raft node
// and the block store. It is reached three ways:
//
//   - as the node's append sink (StripeGroupSink, include/raft/
//     append_sink.hpp): a data replica writes each command's blocks in
//     place at append time, before commit, and the log keeps only the
//     descriptor; a witness keeps descriptors only;
//   - as the node's state machine (StripeGroupStateMachine): apply moves
//     the apply mark, retires the entry from the uncommitted set, applies
//     layouts, and clears the suspect ranges a reconcile rewrote;
//   - by the gateway (task 9) on the data path: request admission against
//     the applied layout (epoch, attachment, generation, read-only), the
//     per-group QoS bucket, the read gate (a read overlapping an
//     uncommitted write waits for it; a range under reconcile answers
//     `repairing`), space checks, and block reads.
//
// **Payloads past a restart, and region copy.** A data replica keeps the
// payloads it appended, by index, until the log drops the entry or the
// window's bound (set_window_limit, 256 MiB by default) pushes the oldest
// out. An entry whose payload is gone, because the node restarted or the
// window moved past it, is rebuilt from the block store's current content
// and flagged `restored`: that content can hold bytes of later entries,
// some never committed, so a member that receives it records the range as
// suspect, and the next reconcile rewrites it. That is the design's region
// copy for a follower behind the window: the current content of each
// range written since its match index, on the same ordered stream.
//
// **Suspect ranges and reconcile.** A data replica records as suspect,
// durably, the ranges of entries it truncates, of every entry past its
// apply mark when it restarts (recover_suspect), and of restored entries
// it receives. A witness records the ranges of entries it truncates, in
// memory. A new leader gathers its own suspect ranges, those its members
// report (add_member_suspect), and its own unapplied suffix, and before
// serving any of that union proposes its own current content of it as
// `reconcile` commands (reconcile_commands). Applying a reconcile clears
// the range on every replica. Until then, reads in the union answer
// `repairing`.
//
// **Store failure.** Once the block store fails, sync() throws, so the
// node's barrier fails and it never acknowledges another write; the
// owner sees failed() and transfers leadership and reports media_error
// (task 10 drives that).
//
// Thread-safe: the node calls the sink and the state machine from its
// own threads, the gateway from others; one mutex covers the group.

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/group_command.hpp>
#include <kythira/khold/khold_proto.hpp>

#include <algorithm>
#include <atomic>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace kythira::khold {

// ---------------------------------------------------------------------------
// Where a group's blocks sit in the volume.

// A volume of `capacity_blocks` striped over `width` groups in units of
// `stripe_unit` bytes; group `index`'s column holds every width-th unit.
struct ColumnGeometry {
    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{0};
    std::uint32_t stripe_unit{0};
    std::uint32_t width{0};
    std::uint32_t index{0};

    [[nodiscard]] static auto of(const proto::VolumeLayout& l, std::uint64_t group_id)
        -> std::optional<ColumnGeometry> {
        const auto g = std::ranges::find(l.groups, group_id, &proto::StripeGroup::group_id);
        if (g == l.groups.end() || l.block_size == 0 || l.stripe_unit < l.block_size) {
            return std::nullopt;
        }
        return ColumnGeometry{l.capacity_blocks, l.block_size, l.stripe_unit,
                              static_cast<std::uint32_t>(l.groups.size()),
                              static_cast<std::uint32_t>(g - l.groups.begin())};
    }

    [[nodiscard]] constexpr auto unit_blocks() const noexcept -> std::uint64_t {
        return stripe_unit / block_size;
    }
    // Blocks of the column: every group gets the same whole number of units.
    [[nodiscard]] constexpr auto column_blocks() const noexcept -> std::uint64_t {
        const auto units = (capacity_blocks + unit_blocks() - 1) / unit_blocks();
        return (units + width - 1) / width * unit_blocks();
    }
    // The column LBA of a part at volume `lba`, or nullopt when the part is
    // past the capacity, crosses a stripe unit or belongs to another group
    // (HoldV2Status::range).
    [[nodiscard]] constexpr auto to_column(std::uint64_t lba, std::uint64_t blocks) const noexcept
        -> std::optional<std::uint64_t> {
        if (blocks == 0 || lba >= capacity_blocks || blocks > capacity_blocks - lba) {
            return std::nullopt;
        }
        const auto unit = lba / unit_blocks();
        const auto within = lba % unit_blocks();
        if (unit % width != index || within + blocks > unit_blocks()) {
            return std::nullopt;
        }
        return (unit / width) * unit_blocks() + within;
    }
    [[nodiscard]] constexpr auto to_volume(std::uint64_t column_lba) const noexcept
        -> std::uint64_t {
        const auto unit = column_lba / unit_blocks();
        return ((unit * width) + index) * unit_blocks() + column_lba % unit_blocks();
    }
};

// ---------------------------------------------------------------------------
// Admission against the applied layout (Requirement 6.5).

enum class Access : std::uint8_t {
    read,
    write,  // write, zero
    // A mirror migration's copier (task 18): reads of the source and
    // hydrate writes to the target, under no attachment (0). Admitted
    // only while the layout is an end of a migration.
    copy,
};

[[nodiscard]] inline auto admit(const proto::VolumeLayout* applied, std::uint64_t epoch,
                                std::uint64_t attachment_id, std::uint32_t generation,
                                Access access) noexcept -> proto::HoldV2Status {
    using S = proto::HoldV2Status;
    if (applied == nullptr || epoch != applied->epoch) {
        // Older: the sender is behind. Newer: this member is; the caller
        // may hold the request briefly before answering.
        return S::stale_epoch;
    }
    if ((applied->flags & proto::layout_flags::io_suspended) != 0) {
        return S::io_suspended;
    }
    if (access == Access::copy) {
        const auto mirror = proto::layout_flags::mirror_source | proto::layout_flags::mirror_target;
        return attachment_id == 0 && generation == 0 && (applied->flags & mirror) != 0 ? S::ok
                                                                                       : S::fenced;
    }
    const auto a = std::ranges::find(applied->attachments, attachment_id,
                                     &proto::VolumeAttachment::attachment_id);
    if (a == applied->attachments.end() || a->generation != generation) {
        return S::fenced;
    }
    if (access == Access::write && a->mode == proto::AttachMode::ro) {
        return S::read_only;
    }
    return S::ok;
}

// ---------------------------------------------------------------------------
// Per-group QoS (Requirement 13.1): the volume's limit divided by the
// stripe width, times the skew allowance (1 + group_skew_pct / 100), in
// units of up to 256 KiB, as token buckets with the burst as depth.

class GroupQos {
public:
    using clock = std::chrono::steady_clock;
    static constexpr std::uint64_t unit_bytes = std::uint64_t{256} * 1024;
    static constexpr std::uint64_t mib = std::uint64_t{1} << 20U;

    GroupQos() = default;

    auto configure(const proto::VolumeLayout& l, clock::time_point now) -> void {
        static constexpr double pct = 100.0;
        const auto width = std::max<std::size_t>(l.groups.size(), 1);
        const double share =
            (1.0 + (static_cast<double>(l.group_skew_pct) / pct)) / static_cast<double>(width);
        configure(l.qos, share, now);
    }

    // `share` of the volume's limits: a group's (above) or a whole
    // attachment's (1.0, the gateway's per-attachment buckets).
    auto configure(const proto::VolumeQos& q, double share, clock::time_point now) -> void {
        _ops = {static_cast<double>(q.iops) * share, static_cast<double>(q.burst_iops) * share};
        _bytes = {static_cast<double>(q.mib_per_s) * static_cast<double>(mib) * share,
                  static_cast<double>(q.burst_mib) * static_cast<double>(mib) * share};
        _ops.level = _ops.depth;
        _bytes.level = _bytes.depth;
        _last = now;
    }

    // Takes one request of `bytes` (a read or write; a zero of any length
    // counts one unit). nullopt: admitted. Otherwise how long until it
    // would be: the caller answers `throttled` with that hint.
    [[nodiscard]] auto admit(clock::time_point now, std::uint64_t bytes)
        -> std::optional<clock::duration> {
        refill(now);
        const double units =
            static_cast<double>(std::max<std::uint64_t>(1, (bytes + unit_bytes - 1) / unit_bytes));
        const auto b = static_cast<double>(bytes);
        const auto wait = std::max(_ops.wait_for(units), _bytes.wait_for(b));
        if (wait > 0.0) {
            return std::chrono::duration_cast<clock::duration>(std::chrono::duration<double>(wait));
        }
        _ops.take(units);
        _bytes.take(b);
        return std::nullopt;
    }

private:
    struct Bucket {
        double rate{0.0};   // per second; 0 means no limit
        double depth{0.0};  // burst
        double level{0.0};
        [[nodiscard]] auto wait_for(double n) const -> double {
            if (rate <= 0.0 || level >= std::min(n, depth)) {
                return 0.0;
            }
            return (std::min(n, depth) - level) / rate;
        }
        auto take(double n) -> void {
            if (rate > 0.0) {
                level -= n;  // may go negative for a part larger than the burst
            }
        }
    };

    auto refill(clock::time_point now) -> void {
        const double dt = std::chrono::duration<double>(now - _last).count();
        _last = now;
        if (dt <= 0.0) {
            return;
        }
        for (auto* b : {&_ops, &_bytes}) {
            b->level = std::min(b->depth, b->level + (b->rate * dt));
        }
    }

    Bucket _ops;
    Bucket _bytes;
    clock::time_point _last{};
};

// ---------------------------------------------------------------------------
// Membership: the controller's layout against the Raft configuration
// (Requirements 6.1, 6.2 and 6.4). The group owner runs one step at a
// time, each through the node's joint consensus, until none is left.

struct GroupMembership {
    std::vector<std::uint64_t> voters;
    std::vector<std::uint64_t> witnesses;  // a subset of voters
    std::vector<std::uint64_t> learners;
    bool joint{false};
};

enum class MembershipAction : std::uint8_t {
    add_learner,
    promote_to_voter,
    promote_to_witness,
    remove_voter,
    remove_learner,
};

struct MembershipStep {
    MembershipAction action{MembershipAction::add_learner};
    std::uint64_t member{0};
    friend auto operator==(const MembershipStep&, const MembershipStep&) -> bool = default;
};

// The next change that brings `current` toward `group`, or nullopt when
// they agree (or a joint change is still running). Adds come before
// removes, so the group never shrinks below what it needs while a
// replacement joins; a member whose kind changes between data and witness
// leaves and comes back as a learner, because a witness holds no blocks
// and a data replica must be rebuilt.
[[nodiscard]] inline auto next_membership_step(const proto::StripeGroup& group,
                                               const GroupMembership& current)
    -> std::optional<MembershipStep> {
    if (current.joint) {
        return std::nullopt;
    }
    auto has = [](const std::vector<std::uint64_t>& v, std::uint64_t id) {
        return std::ranges::find(v, id) != v.end();
    };
    // Wrong-kind voters go first (otherwise their re-add could never start).
    for (const auto id : current.voters) {
        const auto* m = [&]() -> const proto::LayoutMember* {
            auto it = std::ranges::find(group.members, id, &proto::LayoutMember::server_id);
            return it == group.members.end() ? nullptr : &*it;
        }();
        if (m != nullptr && m->kind != proto::MemberKind::learner &&
            (m->kind == proto::MemberKind::witness) != has(current.witnesses, id)) {
            return MembershipStep{MembershipAction::remove_voter, id};
        }
    }
    for (const auto& m : group.members) {
        if (!has(current.voters, m.server_id) && !has(current.learners, m.server_id)) {
            return MembershipStep{MembershipAction::add_learner, m.server_id};
        }
    }
    for (const auto& m : group.members) {
        if (has(current.learners, m.server_id)) {
            if (m.kind == proto::MemberKind::data) {
                return MembershipStep{MembershipAction::promote_to_voter, m.server_id};
            }
            if (m.kind == proto::MemberKind::witness) {
                return MembershipStep{MembershipAction::promote_to_witness, m.server_id};
            }
        }
    }
    auto in_layout = [&](std::uint64_t id) {
        return std::ranges::find(group.members, id, &proto::LayoutMember::server_id) !=
               group.members.end();
    };
    for (const auto id : current.voters) {
        if (!in_layout(id)) {
            return MembershipStep{MembershipAction::remove_voter, id};
        }
    }
    for (const auto id : current.learners) {
        if (!in_layout(id)) {
            return MembershipStep{MembershipAction::remove_learner, id};
        }
    }
    return std::nullopt;
}

// ---------------------------------------------------------------------------
// Lagging reports (Requirement 7.3): the leader's lagging set, as group
// faults when it changes.

class LaggingReporter {
public:
    // The faults to report for a new lagging set: lagging for each member
    // newly in it, caught_up for each that left it.
    [[nodiscard]] auto update(std::vector<std::uint64_t> lagging, std::uint64_t volume_id,
                              std::uint64_t group_id, std::uint64_t epoch, std::uint64_t term)
        -> std::vector<proto::GroupFault> {
        std::ranges::sort(lagging);
        std::vector<proto::GroupFault> out;
        for (const auto id : lagging) {
            if (!std::ranges::binary_search(_lagging, id)) {
                out.push_back(
                    {volume_id, group_id, epoch, term, id, proto::GroupFaultKind::lagging});
            }
        }
        for (const auto id : _lagging) {
            if (!std::ranges::binary_search(lagging, id)) {
                out.push_back(
                    {volume_id, group_id, epoch, term, id, proto::GroupFaultKind::caught_up});
            }
        }
        _lagging = std::move(lagging);
        return out;
    }

private:
    std::vector<std::uint64_t> _lagging;
};

// ---------------------------------------------------------------------------
// The group.

// Thrown into the Raft node from the sink: the append, or the barrier,
// fails, so nothing is acknowledged.
class StripeGroupError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// What the read gate says about a range.
struct ReadGate {
    proto::HoldV2Status status{proto::HoldV2Status::ok};  // ok or repairing
    // The highest uncommitted index overlapping the range; the read waits
    // until the group has applied it. 0: none.
    std::uint64_t wait_for_index{0};
};

class StripeGroup {
public:
    // A data replica over its block store.
    StripeGroup(std::uint64_t group_id, std::unique_ptr<BlockStore> store)
        : _group_id{group_id},
          _block_size{store->block_size()},
          _store{std::move(store)},
          _replayed_through{_store->apply_mark()} {}

    // A witness: descriptors only, no store.
    StripeGroup(std::uint64_t group_id, std::uint32_t block_size)
        : _group_id{group_id}, _block_size{block_size} {}

    StripeGroup(const StripeGroup&) = delete;
    auto operator=(const StripeGroup&) -> StripeGroup& = delete;
    StripeGroup(StripeGroup&&) = delete;
    auto operator=(StripeGroup&&) -> StripeGroup& = delete;
    ~StripeGroup() = default;

    // The payload window's bound (design: 256 MiB per node by default).
    static constexpr std::size_t default_window_limit = std::size_t{256} << 20U;
    auto set_window_limit(std::size_t bytes) -> void {
        const std::lock_guard lock{_mu};
        _window_limit = bytes;
        while (_window_bytes > _window_limit && !_window.empty()) {
            erase_window(_window.begin(), std::next(_window.begin()));
        }
    }
    [[nodiscard]] auto window_bytes() const -> std::size_t {
        const std::lock_guard lock{_mu};
        return _window_bytes;
    }

    // The changed-region map's grain: the group remembers, per region of
    // this many blocks, the newest entry that wrote it, and a snapshot
    // carries the map so that a member installing one rebuilds only the
    // regions written since its own applied index (64 MiB of 4 KiB blocks
    // by default; a 1 TiB column then needs at most 16 Ki regions, 256 KiB
    // of snapshot). Set before the first entry applies: the map's regions
    // are not re-cut.
    static constexpr std::uint32_t default_region_blocks = 16384;
    auto set_region_blocks(std::uint32_t blocks) -> void {
        const std::lock_guard lock{_mu};
        if (blocks != 0 && _region_written.empty()) {
            _region_blocks = blocks;
        }
    }
    [[nodiscard]] auto region_blocks() const -> std::uint32_t {
        const std::lock_guard lock{_mu};
        return _region_blocks;
    }

    [[nodiscard]] auto group_id() const noexcept -> std::uint64_t { return _group_id; }
    [[nodiscard]] auto block_size() const noexcept -> std::uint32_t { return _block_size; }
    [[nodiscard]] auto is_witness() const noexcept -> bool { return !_store; }
    [[nodiscard]] auto failed() const -> bool {
        if (_log_failed.load(std::memory_order_acquire)) {
            return true;
        }
        const std::lock_guard lock{_mu};
        return _store && _store->failed();
    }
    // The Raft log refused a write (a full or failing log device; design
    // "Failure cases", `log_full`): the replica fails as if its store had,
    // witness or not, and stays failed while this object lives.
    auto mark_log_failed() -> void { _log_failed.store(true, std::memory_order_release); }
    [[nodiscard]] auto log_failed() const -> bool {
        return _log_failed.load(std::memory_order_acquire);
    }

    // ── restart ─────────────────────────────────────────────────────────────

    // A data replica that restarts checks every block an entry past its
    // apply mark touched against the newest such entry's descriptor, and
    // records the blocks that do not hold that entry's data as suspect,
    // durably, before the node starts: their payloads may be torn or
    // rolled back. The entries count as pending again, so a later
    // truncation marks their blocks suspect too. A block whose newest entry was restored (its CRCs
    // came from a store, not from the writer) stays suspect too. `descriptors` are the stored
    // commands of those entries, by index.
    auto recover_suspect(const std::map<std::uint64_t, std::vector<std::byte>>& descriptors)
        -> void {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return;
        }
        // Per block: the CRC its newest entry gives it, or nothing when that
        // entry's data cannot be trusted.
        std::map<std::uint64_t, std::optional<std::uint32_t>> expect;
        const std::vector<std::byte> zeros(_block_size, std::byte{0});
        const auto zero_crc = ak::crc32c::of(zeros);
        for (const auto& [index, bytes] : descriptors) {
            if (index <= _store->apply_mark()) {
                continue;
            }
            auto c = decode_command(bytes, _block_size);
            if (!c || !c->touches_blocks()) {
                continue;
            }
            // Still pending: if the new leader's log truncates it, its
            // blocks become suspect like any truncated entry's.
            _pending[index] = {c->lba, c->blocks};
            const bool restored = (c->flags & command_flags::restored) != 0;
            for (std::uint32_t b = 0; b < c->blocks; ++b) {
                if (restored) {
                    expect[c->lba + b] = std::nullopt;
                } else if (c->kind == CommandKind::zero) {
                    expect[c->lba + b] = zero_crc;
                } else if (c->kind == CommandKind::hydrate) {
                    expect[c->lba + b] = std::nullopt;  // fills only unwritten blocks
                } else {
                    expect[c->lba + b] = c->crcs[b];
                }
            }
        }
        std::vector<BlockRange> ranges;
        std::map<std::uint64_t, std::uint32_t> unverified;
        std::vector<std::byte> block(_block_size);
        std::array<std::uint32_t, 1> crc{};
        for (const auto& [lba, want] : expect) {
            bool good = false;
            if (want) {
                auto bad = _store->read(lba, block, crc);
                good = bad && bad->empty() && ak::crc32c::of(block) == *want;
                if (bad && !bad->empty()) {
                    // It would not read (a read error now, or a torn
                    // block): check it again once it reads clean.
                    unverified[lba] = *want;
                }
            }
            if (!good) {
                block_store_format::add_range(ranges, {lba, 1},
                                              std::numeric_limits<std::size_t>::max());
            }
        }
        // A block unreadable before the crash that an unapplied entry may
        // have rewritten no longer holds content that was current then. One
        // that holds its newest entry's data still does: that data becomes
        // current once the entry applies.
        for (const auto& r : ranges) {
            forget_unreadable(r);
        }
        _unverified.merge(unverified);
        if (!ranges.empty() && !_store->add_suspect(ranges)) {
            throw StripeGroupError("khold: recording suspect ranges failed");
        }
        // A cut the store began for an entry the log no longer holds (the
        // store is synced before the log, so a crash can keep the cut and
        // lose its entry) never happened.
        for (const auto& cut : _store->cuts()) {
            if (cut.index <= _store->apply_mark()) {
                continue;
            }
            const auto it = descriptors.find(cut.index);
            auto c = it == descriptors.end()
                         ? std::nullopt
                         : std::optional{decode_command(it->second, _block_size)};
            auto body = c && *c ? cut_body(**c) : std::unexpected(CommandError::bad_kind);
            if (!body || body->cut_id != cut.cut_id) {
                if (!_store->end_cut(cut.cut_id, false)) {
                    throw StripeGroupError("khold: dropping an orphan cut failed");
                }
            }
        }
    }

    [[nodiscard]] auto apply_mark() const -> std::uint64_t {
        const std::lock_guard lock{_mu};
        return _store ? _store->apply_mark() : _applied;
    }

    // ── append sink ─────────────────────────────────────────────────────────

    // Takes a command at append time: a data replica writes its blocks in
    // place. Returns the descriptor to store in the log.
    [[nodiscard]] auto on_append(std::uint64_t index, std::span<const std::byte> bytes)
        -> std::vector<std::byte> {
        const std::lock_guard lock{_mu};
        auto c = decode_command(bytes, _block_size);
        if (!c) {
            throw StripeGroupError("khold: undecodable stripe group command");
        }
        // An append at an index this replica already holds replaces that
        // entry and every later one (a new leader's log conflicted), as a
        // truncation does.
        truncate_pending(index);
        if (c->touches_blocks()) {
            _pending[index] = {c->lba, c->blocks};
        }
        if (_store) {
            // Changes to a chunk count as after a cut by log index (the
            // store copies the chunk aside for cuts before `index`).
            _store->set_entry_index(index);
        }
        if (_store && c->kind == CommandKind::cut && !c->is_descriptor()) {
            begin_cut(*c, index);
        }
        if (_store && c->touches_blocks() && !c->is_descriptor()) {
            store_command(*c);
            _window_bytes += bytes.size();
            _window[index] = std::vector<std::byte>(bytes.begin(), bytes.end());
            // Oldest first: a follower that far behind gets `restored`
            // entries instead, the store's current content of each range,
            // marks them suspect, and the next reconcile settles them (the
            // design's region copy).
            while (_window_bytes > _window_limit && !_window.empty()) {
                erase_window(_window.begin(), std::next(_window.begin()));
            }
        }
        return encode_command(describe_command(std::move(*c)));
    }

    // The full command for a stored descriptor.
    [[nodiscard]] auto rehydrate(std::uint64_t index, std::span<const std::byte> stored)
        -> std::vector<std::byte> {
        const std::lock_guard lock{_mu};
        if (auto it = _window.find(index); it != _window.end()) {
            return it->second;
        }
        auto c = decode_command(stored, _block_size);
        if (!c) {
            throw StripeGroupError("khold: undecodable stored command");
        }
        if (!c->carries_blocks() || !_store) {
            // zero and layout carry nothing more; a witness has only this.
            if (_store) {
                c->flags &= ~command_flags::descriptor;
            }
            return encode_command(*c);
        }
        // Restored: the store's current content, which may be newer.
        c->flags = (c->flags & ~command_flags::descriptor) | command_flags::restored;
        c->payload.assign(static_cast<std::size_t>(c->blocks) * _block_size, std::byte{0});
        std::vector<std::uint32_t> crcs(c->blocks);
        auto bad = _store->read(c->lba, c->payload, crcs);
        if (!bad) {
            throw StripeGroupError("khold: reading a payload back failed");
        }
        // Bad blocks travel as they read, with their own CRCs: the receiver
        // marks the range suspect and the next reconcile replaces it.
        for (std::uint32_t i = 0; i < c->blocks; ++i) {
            c->crcs[i] = ak::crc32c::of(std::span{c->payload}.subspan(
                static_cast<std::size_t>(i) * _block_size, _block_size));
        }
        return encode_command(*c);
    }

    [[nodiscard]] auto describe(std::span<const std::byte> bytes) const -> std::vector<std::byte> {
        auto c = decode_command(bytes, _block_size);
        if (!c) {
            throw StripeGroupError("khold: undecodable stripe group command");
        }
        return encode_command(describe_command(std::move(*c)));
    }

    // The append sink's sync: every payload taken so far is durable, with
    // the apply mark. Throws once the store has failed.
    auto sync() -> void {
        std::function<void(std::chrono::nanoseconds)> observer;
        std::chrono::nanoseconds took{0};
        {
            const std::lock_guard lock{_mu};
            if (!_store) {
                return;
            }
            const bool work = _store->needs_sync();
            const auto start = std::chrono::steady_clock::now();
            if (!_store->sync()) {
                throw StripeGroupError("khold: block store failed");
            }
            if (work && _sync_observer) {
                observer = _sync_observer;
                took = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - start);
            }
        }
        if (observer) {
            observer(took);
        }
    }

    // Called after each sync() that made something durable, with how long
    // the store took: the leader's own durable-write latency for
    // fail-slow detection (fail_slow.hpp). Called without the group's
    // lock, on the syncing thread.
    auto set_sync_observer(std::function<void(std::chrono::nanoseconds)> observer) -> void {
        const std::lock_guard lock{_mu};
        _sync_observer = std::move(observer);
    }

    // The log dropped entries at `index` and above (a leader's log
    // conflicted): their ranges may hold bytes no committed entry wrote.
    auto on_truncate(std::uint64_t index) -> void {
        const std::lock_guard lock{_mu};
        truncate_pending(index);
        _installed.reset();
    }

private:
    // on_truncate()'s work, with the lock held.
    auto truncate_pending(std::uint64_t index) -> void {
        std::vector<BlockRange> ranges;
        for (auto it = _pending.lower_bound(index); it != _pending.end();) {
            ranges.push_back(it->second);
            // Its bytes stay in the store: a reconcile from before the
            // truncation point must not settle them (see apply()).
            _settle_floor.emplace_back(it->second, index);
            it = _pending.erase(it);
        }
        erase_window(_window.lower_bound(index), _window.end());
        // A cut whose entry is gone never happened; its chunks go back to
        // `changes` for the next one.
        if (_store && _store->tracking() && !_store->drop_cuts_from(index)) {
            throw StripeGroupError("khold: dropping truncated cuts failed");
        }
        if (ranges.empty()) {
            return;
        }
        for (const auto& r : ranges) {
            forget_unreadable(r);
        }
        if (_store) {
            if (!_store->add_suspect(ranges)) {
                throw StripeGroupError("khold: recording suspect ranges failed");
            }
        } else {
            for (const auto& r : ranges) {
                block_store_format::add_range(_witness_suspect, r, block_store_format::max_suspect);
            }
        }
    }

    // A block that became suspect for another reason, or was settled, is
    // no longer only unreadable.
    // The store keeps the reason with the suspect ranges, so the caller's
    // next add_suspect() makes this durable with the new reason.
    auto forget_unreadable(const BlockRange& r) -> void {
        if (_store) {
            _store->forget_unreadable(r);
        }
        _unverified.erase(_unverified.lower_bound(r.lba), _unverified.lower_bound(r.end()));
    }

    // Whether this member can vouch for suspect block `lba`, whose content
    // is `block`: it is suspect only because it would not read, or a
    // restart could not read it and it now holds the data its newest
    // entry then gave it (see recover_suspect).
    [[nodiscard]] auto vouched(std::uint64_t lba, std::span<const std::byte> block) const -> bool {
        if (only_unreadable({lba, 1}, {lba, 1})) {
            return true;
        }
        const auto it = _unverified.find(lba);
        return it != _unverified.end() && ak::crc32c::of(block) == it->second;
    }

public:
    auto release_before(std::uint64_t index) -> void {
        const std::lock_guard lock{_mu};
        erase_window(_window.begin(), _window.lower_bound(index));
        if (_installed && index == _installed->index + 1) {
            // The node kept its log past the snapshot it just installed:
            // its entry at the snapshot's index matched the leader's, so
            // every entry through it was the leader's (Log Matching) and
            // was written here at append time. The regions restore marked
            // hold the leader's bytes after all.
            for (const auto& r : _installed->added) {
                (void)_store->clear_suspect(r);
                block_store_format::remove_range(_missed, r);
            }
            _pending.erase(_pending.begin(), _pending.upper_bound(_installed->index));
        }
        _installed.reset();
    }

    // ── state machine ───────────────────────────────────────────────────────

    auto apply(std::span<const std::byte> bytes, std::uint64_t index) -> void {
        const std::lock_guard lock{_mu};
        _pending.erase(_pending.begin(), _pending.upper_bound(index));
        _applied = std::max(_applied, index);
        auto c = decode_command(bytes, _block_size);
        if (c && c->kind == CommandKind::layout) {
            apply_layout(c->payload);
        }
        if (c && c->is_cut()) {
            apply_cut(*c, index);
        }
        if (c && c->kind == CommandKind::hydrated && _store) {
            // At commit, not at append: by now every hydrate entry before
            // it is committed too, so no truncation can take their blocks
            // back (BlockStore::mark_hydrated). A range the store refuses
            // came from a leader with another geometry; it marks nothing.
            (void)_store->mark_hydrated(c->lba, c->blocks);
        }
        // A reconcile (or settling zero) rewrites blocks with the content
        // every clean replica already holds; a member that missed it keeps
        // its own suspect mark for whatever it had wrong. Counting it as a
        // change would have a snapshot from the member doing the rebuild
        // mark the very regions it copied from the other replica.
        const bool rebuilds =
            c && (c->kind == CommandKind::reconcile ||
                  (c->kind == CommandKind::zero && (c->flags & command_flags::settles) != 0));
        if (c && !rebuilds && c->touches_blocks() && c->blocks != 0) {
            const auto last = (c->lba + c->blocks - 1) / _region_blocks;
            for (auto region = c->lba / _region_blocks; region <= last; ++region) {
                auto& newest = _region_written[region];
                newest = std::max(newest, index);
            }
        }
        if (c && (c->kind == CommandKind::reconcile ||
                  (c->kind == CommandKind::zero && (c->flags & command_flags::settles) != 0))) {
            // The range is settled, except where a later entry, not applied
            // yet, touches it: that entry's own bytes decide there (a node
            // replaying its log after a restart applies old reconciles
            // under newer, possibly torn, writes).
            // Nor where a later entry was truncated before this applied: its
            // bytes are in the store and only a reconcile proposed after the
            // truncation point settles them. And a node replaying entries
            // its store had applied before a restart settles nothing: the
            // floors those truncations set are gone with the old process.
            std::vector<BlockRange> settled{{c->lba, c->blocks}};
            if (index <= _replayed_through) {
                settled.clear();
            }
            for (auto it = _pending.upper_bound(index); it != _pending.end(); ++it) {
                block_store_format::remove_range(settled, it->second);
            }
            for (const auto& [r, floor] : _settle_floor) {
                if (floor > index) {
                    block_store_format::remove_range(settled, r);
                }
            }
            for (const auto& r : settled) {
                forget_unreadable(r);
                if (_store) {
                    (void)_store->clear_suspect(r);
                } else {
                    block_store_format::remove_range(_witness_suspect, r);
                }
                block_store_format::remove_range(_reconciling, r);
            }
        }
        // Every reconcile from now on comes after these truncation points.
        std::erase_if(_settle_floor, [&](const auto& f) { return f.second <= _applied; });
        if (_store) {
            // A restarted node applies its log again from its snapshot; the
            // mark never moves back.
            _store->set_apply_mark(std::max(_store->apply_mark(), index));
        }
    }

    // A group snapshot: the applied index, the newest layout frame and the
    // changed-region map (grain, count, then region and newest writing
    // index per written region). The store's apply mark is made durable
    // first, so that this replica, restarting from the snapshot, knows its
    // column already holds it.
    [[nodiscard]] auto snapshot_state() const -> std::vector<std::byte> {
        const std::lock_guard lock{_mu};
        if (_store) {
            (void)_store->sync();  // a failure shows through failed()
        }
        std::vector<std::byte> out;
        ak::wire::Writer w{out};
        w.le64(_applied);
        w.le32(static_cast<std::uint32_t>(_layout_frame.size()));
        w.bytes(_layout_frame);
        w.le32(_region_blocks);
        w.le64(_region_written.size());
        for (const auto& [region, index] : _region_written) {
            w.le64(region);
            w.le64(index);
        }
        // Phase 2 (task 27d): the group's snapshot base and its open cuts.
        w.le64(_base.cut_id);
        w.bytes(_base.part);
        w.le32(static_cast<std::uint32_t>(_open_cuts.size()));
        for (const auto& [id, cut] : _open_cuts) {
            w.le64(id);
            w.le64(cut.index);
            w.u8(static_cast<std::uint8_t>(cut.kind));
        }
        // Task 28: the hydration bitmap, so that a replica joining a
        // sourced volume mid-copy knows which chunks the group has
        // already hydrated (see restore_snapshot). 0, or 1, the chunk
        // shift and the bitmap.
        if (_store && _store->hydrating()) {
            const auto bits = _store->hydration_bitmap();
            w.u8(1);
            w.u8(_store->hydration_chunk_shift());
            w.le32(static_cast<std::uint32_t>(bits.size()));
            w.bytes(std::as_bytes(bits));
        } else {
            w.u8(0);
        }
        return out;
    }

    // A snapshot installed. Restarting from its own snapshot, a data
    // replica's store already holds every command the snapshot covers
    // (its apply mark says so, made durable by snapshot_state()), and
    // recover_suspect() handled what lies past it. From a leader's
    // snapshot, entries this member may never have seen are gone from the
    // log: the regions the snapshot's map says were written after this
    // member's own applied index become suspect until the leader's
    // reconcile rebuilds them a chunk at a time with sparse ranges skipped
    // (begin_reconcile). What the node does with its log next settles the
    // rest. Discarding it (its entry at the snapshot's index did not match)
    // truncates from 1, so on_truncate() marks every entry it had appended
    // and not applied. Keeping it (the entry matched) releases the entries
    // through the snapshot's index, so release_before() clears the marked
    // regions again: those entries were the leader's and were written here
    // at append time. The column is synced first, so that the apply mark
    // moving past it never covers blocks a power loss could still roll
    // back.
    auto restore_snapshot(std::span<const std::byte> state, std::uint64_t index) -> void {
        const std::lock_guard lock{_mu};
        ak::wire::Reader r{state};
        const auto applied = r.le64();
        const auto len = r.le32();
        if (!applied || !len) {
            throw StripeGroupError("khold: bad group snapshot");
        }
        auto frame = r.bytes(*len);
        if (!frame) {
            throw StripeGroupError("khold: bad group snapshot");
        }
        const auto grain = r.le32();
        const auto count = r.le64();
        if (!grain || !count || *grain == 0) {
            throw StripeGroupError("khold: bad group snapshot");
        }
        std::map<std::uint64_t, std::uint64_t> written;
        for (std::uint64_t i = 0; i < *count; ++i) {
            const auto region = r.le64();
            const auto newest = r.le64();
            if (!region || !newest) {
                throw StripeGroupError("khold: bad group snapshot");
            }
            written[*region] = *newest;
        }
        // Snapshots from before phase 2 end here.
        CutBase base;
        std::map<std::uint64_t, OpenCut> open;
        if (r.remaining() != 0) {
            const auto base_cut = r.le64();
            const auto part = r.bytes(base.part.size());
            const auto n = r.le32();
            if (!base_cut || !part || !n || *n > max_open_cuts) {
                throw StripeGroupError("khold: bad group snapshot");
            }
            base.cut_id = *base_cut;
            std::copy(part->begin(), part->end(), base.part.begin());
            for (std::uint32_t i = 0; i < *n; ++i) {
                const auto id = r.le64();
                const auto at = r.le64();
                const auto kind = r.u8();
                if (!id || !at || !kind || *id == 0 ||
                    (*kind != static_cast<std::uint8_t>(CutCommandKind::snapshot) &&
                     *kind != static_cast<std::uint8_t>(CutCommandKind::clone))) {
                    throw StripeGroupError("khold: bad group snapshot");
                }
                open[*id] = {*at, static_cast<CutCommandKind>(*kind)};
            }
        }
        // Snapshots from before task 28's bitmap end here.
        std::optional<std::uint8_t> hydrated_shift;
        std::vector<std::uint8_t> hydrated_bits;
        if (r.remaining() != 0) {
            const auto present = r.u8();
            if (!present || *present > 1) {
                throw StripeGroupError("khold: bad group snapshot");
            }
            if (*present == 1) {
                const auto shift = r.u8();
                const auto n = r.le32();
                if (!shift || !n) {
                    throw StripeGroupError("khold: bad group snapshot");
                }
                const auto bits = r.bytes(*n);
                if (!bits) {
                    throw StripeGroupError("khold: bad group snapshot");
                }
                hydrated_shift = *shift;
                hydrated_bits.resize(bits->size());
                std::memcpy(hydrated_bits.data(), bits->data(), bits->size());
            }
        }
        if (r.remaining() != 0) {
            throw StripeGroupError("khold: bad group snapshot");
        }
        // Compared with the group commands the snapshot covers, not with
        // its Raft index: entries the state machine never sees (lagging
        // and in-sync markers, other configuration entries) can follow the
        // last command, and a node restarting from its own snapshot taken
        // just after one would otherwise mark its whole column suspect.
        // Applied commands are committed ones, so a store whose mark
        // reaches `applied` holds the same blocks as the snapshot's sender.
        const bool own = _store && _store->apply_mark() >= *applied;
        const auto mine = _applied;
        _applied = std::max(index, *applied);
        _region_blocks = *grain;
        _region_written = std::move(written);
        _base = base;
        _open_cuts = std::move(open);
        if (!frame->empty()) {
            _layout.reset();
            apply_layout(*frame);
        }
        if (_store && _store->tracking()) {
            // A cut the snapshot no longer holds open ended in entries
            // this member never applied; one it does not hold at all is
            // one this member never stored (it cannot upload it).
            for (const auto& cut : _store->cuts()) {
                if (cut.index <= index && !_open_cuts.contains(cut.cut_id) &&
                    !_store->end_cut(cut.cut_id, false)) {
                    throw StripeGroupError("khold: ending a cut failed");
                }
            }
        }
        if (own) {
            _pending.erase(_pending.begin(), _pending.upper_bound(index));
            return;
        }
        if (!_store) {
            // A witness holds no blocks; its log decides nothing here.
            _pending.erase(_pending.begin(), _pending.upper_bound(index));
            return;
        }
        constexpr auto unbounded = std::numeric_limits<std::size_t>::max();
        std::vector<BlockRange> suspect;
        const auto capacity = _store->capacity_blocks();
        for (const auto& [region, newest] : _region_written) {
            const auto lba = region * _region_blocks;
            if (newest > mine && lba < capacity) {
                block_store_format::add_range(
                    suspect, {lba, std::min<std::uint64_t>(_region_blocks, capacity - lba)},
                    unbounded);
            }
        }
        // What this install adds, so that keeping the log can take back
        // exactly that.
        Installed installed{.index = index, .added = suspect};
        for (const auto& r : _store->suspect()) {
            block_store_format::remove_range(installed.added, r);
        }
        erase_window(_window.begin(), _window.upper_bound(index));
        if (!_store->sync()) {
            throw StripeGroupError("khold: syncing before a snapshot install failed");
        }
        for (const auto& r : suspect) {
            forget_unreadable(r);  // its bytes may be older than the snapshot
        }
        if (!suspect.empty() && !_store->add_suspect(suspect)) {
            throw StripeGroupError("khold: recording suspect ranges failed");
        }
        for (const auto& r : suspect) {
            block_store_format::add_range(_missed, r, unbounded);
        }
        // The regions it missed changed since this member's last cut, as
        // far as it can tell: the next cut uploads them (a superset).
        for (const auto& r : suspect) {
            if (!_store->mark_changed(r.lba, r.blocks)) {
                throw StripeGroupError("khold: marking changed chunks failed");
            }
        }
        // A replica joining a sourced volume starts with every chunk
        // unhydrated (apply_layout). Left so, as leader it would fetch the
        // source again for chunks the group finished long ago, and the
        // hydrate it proposed would refill, on every replica, blocks the
        // guest has zeroed since. So it takes the sender's bitmap: every
        // chunk hydrated there holds its content in the regions just
        // marked suspect, which the leader rebuilds here before anything
        // reads them, and the suspect ranges reach the disk before the
        // bits do (sync() writes the bitmap last). Bits only ever get set,
        // and this member applied less than the sender, so its own bits
        // are a subset: or-ing is taking the sender's.
        if (hydrated_shift && _store->hydrating() &&
            *hydrated_shift == _store->hydration_chunk_shift()) {
            const auto chunk = std::uint64_t{1} << *hydrated_shift;
            const auto chunks = snapshot_format::chunk_count(capacity, *hydrated_shift);
            if (hydrated_bits.size() != snapshot_format::bitmap_bytes(chunks)) {
                throw StripeGroupError("khold: bad group snapshot");
            }
            for (std::uint64_t c = 0; c < chunks; ++c) {
                if (!snapshot_format::bit(hydrated_bits, c) || _store->hydrated(c)) {
                    continue;
                }
                const auto lba = c * chunk;
                if (!_store->mark_hydrated(lba, std::min(chunk, capacity - lba))) {
                    throw StripeGroupError("khold: marking hydrated chunks failed");
                }
            }
        }
        _store->set_apply_mark(_applied);
        _installed = std::move(installed);
    }

    // ── layouts ─────────────────────────────────────────────────────────────

    // ── cuts (phase 2) ──────────────────────────────────────────────────────

    // The column chunk in blocks: min(1 MiB, the stripe unit), so that a
    // chunk never spans two stripe units (design "Chunks and columns").
    static constexpr std::uint64_t max_chunk_bytes = std::uint64_t{1} << 20U;

    // The cuts applied here and not yet ended, by cut ID.
    struct OpenCut {
        std::uint64_t index{0};
        CutCommandKind kind{CutCommandKind::snapshot};
        friend constexpr auto operator==(const OpenCut&, const OpenCut&) -> bool = default;
    };
    [[nodiscard]] auto open_cuts() const -> std::map<std::uint64_t, OpenCut> {
        const std::lock_guard lock{_mu};
        return _open_cuts;
    }
    // The last cut this group completed and the digest of its part: the
    // base of the group's next part (zero: none yet).
    struct CutBase {
        std::uint64_t cut_id{0};
        std::array<std::byte, 32> part{};
        friend constexpr auto operator==(const CutBase&, const CutBase&) -> bool = default;
    };
    [[nodiscard]] auto cut_base() const -> CutBase {
        const std::lock_guard lock{_mu};
        return _base;
    }
    // Whether column chunk `c` changed since this replica's last cut
    // (false without tracking).
    [[nodiscard]] auto chunk_changed(std::uint64_t c) const -> bool {
        const std::lock_guard lock{_mu};
        return _store && _store->changed(c);
    }
    // Whether this data replica holds the frozen view of `cut_id` (it
    // stored the cut's entry): only such a member can upload it.
    [[nodiscard]] auto holds_cut(std::uint64_t cut_id) const -> bool {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return false;
        }
        const auto cuts = _store->cuts();
        return std::ranges::any_of(cuts, [&](const CutInfo& c) { return c.cut_id == cut_id; });
    }

    // The column chunks cut `cut_id` must upload (task 27e), in order;
    // nothing on a member that does not hold the cut.
    [[nodiscard]] auto pending_chunks(std::uint64_t cut_id) const
        -> std::optional<std::vector<std::uint64_t>> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::nullopt;
        }
        auto r = _store->pending_chunks(cut_id);
        if (!r) {
            return std::nullopt;
        }
        return std::move(*r);
    }
    // Column blocks [lba, + out / block size) as cut `cut_id` froze them
    // (BlockStore::read_frozen): true when every block read clean, false
    // when one is bad, nothing when the cut is gone or the store fails.
    // Safe from an uploader's own thread: the group's lock covers it
    // against the applies that preserve chunks.
    // Whether column chunk `c` was not yet hydrated when cut `cut_id` was
    // taken, so that its unwritten blocks in the frozen view stand for
    // the source's content (task 28); nullopt when this member cannot say.
    [[nodiscard]] auto unhydrated_at_cut(std::uint64_t cut_id, std::uint64_t c) const
        -> std::optional<bool> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::nullopt;
        }
        auto r = _store->unhydrated_at_cut(cut_id, c);
        return r ? std::optional<bool>{*r} : std::nullopt;
    }

    [[nodiscard]] auto read_frozen(std::uint64_t cut_id, std::uint64_t lba,
                                   std::span<std::byte> out, std::span<std::uint32_t> crcs)
        -> std::optional<bool> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::nullopt;
        }
        auto r = _store->read_frozen(cut_id, lba, out, crcs);
        if (!r) {
            return std::nullopt;
        }
        return r->empty();
    }

    [[nodiscard]] auto layout() const -> std::optional<proto::VolumeLayout> {
        const std::lock_guard lock{_mu};
        return _layout;
    }
    [[nodiscard]] auto layout_epoch() const -> std::uint64_t {
        const std::lock_guard lock{_mu};
        return _layout ? _layout->epoch : 0;
    }
    [[nodiscard]] auto geometry() const -> std::optional<ColumnGeometry> {
        const std::lock_guard lock{_mu};
        return _geometry;
    }

    // The command proposing a layout frame the node has verified (its
    // signature under the controller's key, Requirement 6.3): refused when
    // it does not decode, does not name this group, or is not newer than
    // the applied one.
    [[nodiscard]] auto layout_command(std::span<const std::byte> frame) const
        -> std::optional<GroupCommand> {
        auto l = proto::decode_volume_layout(frame);
        if (!l || !ColumnGeometry::of(*l, _group_id)) {
            return std::nullopt;
        }
        const std::lock_guard lock{_mu};
        if (_layout && l->epoch <= _layout->epoch) {
            return std::nullopt;
        }
        GroupCommand c;
        c.kind = CommandKind::layout;
        c.epoch = l->epoch;
        c.payload.assign(frame.begin(), frame.end());
        return c;
    }

    // ── data path ───────────────────────────────────────────────────────────

    [[nodiscard]] auto admit(std::uint64_t epoch, std::uint64_t attachment_id,
                             std::uint32_t generation, Access access) const -> proto::HoldV2Status {
        const std::lock_guard lock{_mu};
        if (_store && _store->failed()) {
            return proto::HoldV2Status::io_error;
        }
        return kythira::khold::admit(_layout ? &*_layout : nullptr, epoch, attachment_id,
                                     generation, access);
    }

    [[nodiscard]] auto qos_admit(GroupQos::clock::time_point now, std::uint64_t bytes)
        -> std::optional<GroupQos::clock::duration> {
        const std::lock_guard lock{_mu};
        return _qos.admit(now, bytes);
    }

    // Before a write is proposed: whether its blocks fit (no_space never
    // enters the log).
    [[nodiscard]] auto check_space(std::uint64_t column_lba, std::uint64_t blocks)
        -> std::expected<void, StoreError> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::unexpected(StoreError::bad_request);
        }
        return _store->check_space(column_lba, blocks);
    }

    [[nodiscard]] auto read_gate(std::uint64_t column_lba, std::uint64_t blocks) const -> ReadGate {
        const std::lock_guard lock{_mu};
        const BlockRange want{column_lba, blocks};
        ReadGate g;
        for (const auto& r : _reconciling) {
            if (overlaps(r, want)) {
                g.status = proto::HoldV2Status::repairing;
                return g;
            }
        }
        for (const auto& [index, r] : _pending) {
            if (overlaps(r, want)) {
                g.wait_for_index = index;
            }
        }
        return g;
    }

    [[nodiscard]] auto read(std::uint64_t column_lba, std::span<std::byte> out,
                            std::span<std::uint32_t> crcs)
        -> std::expected<BlockStore::BadBlocks, StoreError> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::unexpected(StoreError::bad_request);
        }
        return _store->read(column_lba, out, crcs);
    }

    // ── reconcile ───────────────────────────────────────────────────────────

    // Suspect ranges here: the store's (data) or the truncated descriptors'
    // (witness). What a member reports to a new leader.
    [[nodiscard]] auto suspect() const -> std::vector<BlockRange> {
        const std::lock_guard lock{_mu};
        return _store ? _store->suspect() : _witness_suspect;
    }

    // Blocks this data replica is still being rebuilt in: suspect ranges
    // it took from a leader's snapshot (the regions written after its own
    // applied index) or from `restored` entries (the leader's current
    // content, which may hold bytes of later entries), and that no
    // reconcile has settled yet. Its copy there is older than the group's,
    // so it must not lead while any are left: elected, it would need a
    // peer for them, and the old leader's copy of any block its own
    // unfinished writes touched is truncated to suspect when it comes back
    // (both suspect, so the block would be recorded lost). In memory: a
    // restart forgets it, and recover_suspect() then decides alone.
    [[nodiscard]] auto rebuilding_blocks() -> std::uint64_t {
        const std::lock_guard lock{_mu};
        if (!_store || _missed.empty()) {
            return 0;
        }
        // What has settled since (reconcile applied, log kept past an
        // install) is suspect no more.
        // Both lists are sorted and disjoint: one merge pass, as this runs
        // on every tick while a rebuild lasts.
        const auto suspect = _store->suspect();
        std::vector<BlockRange> still;
        for (std::size_t i = 0, j = 0; i < suspect.size() && j < _missed.size();) {
            const auto& a = suspect[i];
            const auto& b = _missed[j];
            const auto lba = std::max(a.lba, b.lba);
            const auto end = std::min(a.end(), b.end());
            if (lba < end) {
                still.push_back({lba, end - lba});
            }
            if (a.end() < b.end()) {
                ++i;
            } else {
                ++j;
            }
        }
        _missed = std::move(still);
        std::uint64_t n = 0;
        for (const auto& r : _missed) {
            n += r.blocks;
        }
        return n;
    }

    // Blocks this replica found bad (a read's EIO or CRC mismatch): suspect
    // from now on, durably, so the next reconcile copies them from a peer
    // (Requirement 9.4). False if the store could not record them.
    [[nodiscard]] auto mark_suspect(std::span<const BlockRange> ranges) -> bool {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return true;
        }
        for (const auto& r : ranges) {
            forget_unreadable(r);
        }
        return _store->add_suspect(ranges).has_value();
    }

    // The blocks a leader's read found bad (EIO or CRC mismatch): suspect,
    // as mark_suspect, and recorded in the store as suspect only because
    // they would not read (BlockStore::add_unreadable, durable like the
    // suspect ranges, so a restart keeps the reason). The content of such a block was current when
    // the leader read it, and stays current while this member applies
    // every entry, so once it reads back clean against its stored CRC it
    // may settle the range (reread() on a leader, copy_out() on a peer),
    // even when the other data replica's copy is suspect too. Any other
    // reason to suspect the block (a truncated entry, a restored payload,
    // a snapshot, an unapplied entry that a restart cannot vouch for)
    // forgets it. A CRC mismatch never reads clean.
    [[nodiscard]] auto mark_unreadable(std::span<const std::uint64_t> blocks) -> bool {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return true;
        }
        std::vector<BlockRange> ranges;
        for (const auto b : blocks) {
            block_store_format::add_range(ranges, {b, 1}, std::numeric_limits<std::size_t>::max());
        }
        return _store->add_unreadable(ranges).has_value();
    }

    // Whether some block is suspect only because it would not read (see
    // mark_unreadable).
    [[nodiscard]] auto has_unreadable() const -> bool {
        const std::lock_guard lock{_mu};
        return _store && !_store->unreadable().empty();
    }

    // A new leader adds what a member reported.
    auto add_member_suspect(std::span<const BlockRange> ranges) -> void {
        const std::lock_guard lock{_mu};
        for (const auto& r : ranges) {
            block_store_format::add_range(_remote_suspect, r, block_store_format::max_suspect);
        }
    }

    // Each round of a leader's reconcile (RaftLocalGroup::lead). Under
    // reconcile, so reads and writes there answer `repairing` until the
    // round's commands apply: this leader's own suspect ranges, its own
    // unapplied entries' ranges, and the next chunk of what its members
    // reported (add_member_suspect). The reports wait in a queue and go
    // out `chunk_blocks` at a time, so a member rebuilding a whole column
    // (a learner, a restored snapshot) never puts the volume under
    // reconcile, and the leader never reads it all into memory at once.
    //
    // Returns the reconcile commands carrying this leader's current
    // content where that content is known good, at most `max_blocks`
    // blocks each: blocks it holds unwritten go as `zero` commands flagged
    // `settles` (sparse ranges cost no payload and stay unwritten on the
    // member). Its own suspect blocks, and any it cannot read correctly,
    // are not: a crash may have torn or rolled them back, so they are
    // listed in `needs_peer`, to be copied from a data member whose log
    // matches this leader's (copy_out) or settled from its own copy if
    // only a failed read made them suspect (reread). They stay under
    // reconcile until then. `unreadable` lists the blocks among them that
    // read bad here; `more` says reported ranges still wait.
    struct ReconcilePlan {
        std::vector<GroupCommand> commands;
        std::vector<BlockRange> needs_peer;
        std::vector<std::uint64_t> unreadable;
        bool more{false};
        std::uint64_t payload_blocks{0};  // blocks the commands carry
    };
    [[nodiscard]] auto begin_reconcile(
        std::uint32_t max_blocks = GroupCommand::max_blocks,
        std::uint64_t chunk_blocks = std::numeric_limits<std::uint64_t>::max())
        -> std::expected<ReconcilePlan, StoreError> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::unexpected(StoreError::bad_request);
        }
        constexpr auto unbounded = std::numeric_limits<std::size_t>::max();
        max_blocks = std::max<std::uint32_t>(max_blocks, 1);
        const std::vector<BlockRange> own = _store->suspect();
        for (const auto& r : _remote_suspect) {
            block_store_format::add_range(_remote_todo, r, unbounded);
        }
        _remote_suspect.clear();
        for (const auto& r : own) {
            block_store_format::remove_range(_remote_todo, r);
        }
        std::vector<BlockRange> from_here;
        for (const auto& [_, r] : _pending) {
            block_store_format::add_range(from_here, r, unbounded);
        }
        // The next chunk of reported ranges, lowest LBA first.
        std::uint64_t budget = std::max<std::uint64_t>(chunk_blocks, 1);
        while (budget > 0 && !_remote_todo.empty()) {
            const auto r = _remote_todo.front();
            const BlockRange take{r.lba, std::min(r.blocks, budget)};
            block_store_format::add_range(from_here, take, unbounded);
            block_store_format::remove_range(_remote_todo, take);
            budget -= take.blocks;
        }
        for (const auto& r : own) {
            block_store_format::remove_range(from_here, r);
        }
        std::vector<BlockRange> gated = own;
        for (const auto& r : from_here) {
            block_store_format::add_range(gated, r, unbounded);
        }
        ReconcilePlan plan;
        plan.needs_peer = own;
        plan.more = !_remote_todo.empty();
        for (const auto& r : from_here) {
            if (auto ok = plan_range(r, max_blocks, plan); !ok) {
                return std::unexpected(ok.error());
            }
        }
        _reconciling = std::move(gated);
        return plan;
    }

    // Whether reported ranges still wait for a reconcile round.
    [[nodiscard]] auto reconcile_queued() const -> bool {
        const std::lock_guard lock{_mu};
        return !_remote_todo.empty() || !_remote_suspect.empty();
    }

    // On a data member asked for a leader's `needs_peer` range: a reconcile
    // command carrying this member's content of `r`, or nothing when any of
    // it reads bad here or is suspect for a reason other than a read that
    // failed (mark_unreadable). The caller must first make sure this
    // member's log matches the leader's (same last index and term), so its
    // in-place content is the leader's log's.
    [[nodiscard]] auto copy_out(BlockRange r) const -> std::optional<GroupCommand> {
        return copy_out_checked(r).command;
    }

    // copy_out, saying why nothing came: `corrupt` when this member's
    // copy reads bad (an EIO, a CRC mismatch, or a block recorded lost),
    // `suspect` when it reads clean but this member cannot vouch for it
    // (a truncated entry, a restart it could not check).
    struct PeerCopyResult {
        PeerCopyResult() = default;
        // NOLINTNEXTLINE(google-explicit-constructor): a plain copy converts
        PeerCopyResult(std::optional<GroupCommand> c, bool bad = false, bool unvouched = false)
            : command{std::move(c)}, corrupt{bad}, suspect{unvouched} {}
        std::optional<GroupCommand> command;
        bool corrupt{false};
        bool suspect{false};
    };
    [[nodiscard]] auto copy_out_checked(BlockRange r) const -> PeerCopyResult {
        const std::lock_guard lock{_mu};
        if (!_store || r.blocks == 0 || r.blocks > GroupCommand::max_blocks) {
            return {};
        }
        GroupCommand c;
        c.kind = CommandKind::reconcile;
        c.lba = r.lba;
        c.blocks = static_cast<std::uint32_t>(r.blocks);
        c.payload.resize(static_cast<std::size_t>(r.blocks) * _block_size);
        c.crcs.resize(r.blocks);
        // A copy that reads bad is corrupt whatever else made it suspect
        // (this member's own scrub, say); one that reads clean still needs
        // vouching for.
        auto bad = _store->read(r.lba, c.payload, c.crcs);
        if (!bad) {
            return {};
        }
        if (!bad->empty()) {
            return {std::nullopt, true};
        }
        for (std::uint64_t i = 0; i < r.blocks; ++i) {
            const auto block = std::span{c.payload}.subspan(
                static_cast<std::size_t>(i) * _block_size, _block_size);
            if (is_suspect(r.lba + i) && !vouched(r.lba + i, block)) {
                return {std::nullopt, false, true};
            }
            c.crcs[i] = ak::crc32c::of(block);
        }
        return {std::move(c), false};
    }

    // On a leader, for its own suspect blocks: a reconcile command carrying
    // them if every one is suspect only because it would not read
    // (mark_unreadable) and now reads back clean, or is one a restart
    // could not read that now holds its newest entry's data (vouched()).
    // A block suspect for any other reason (a crash, a truncated entry)
    // may be stale and needs a peer. Nothing while an unapplied entry overlaps the range: its
    // content is still moving.
    [[nodiscard]] auto reread(BlockRange r) const -> std::optional<GroupCommand> {
        const std::lock_guard lock{_mu};
        if (!_store || r.blocks == 0 || r.blocks > GroupCommand::max_blocks) {
            return std::nullopt;
        }
        for (const auto& [_, p] : _pending) {
            if (overlaps(p, r)) {
                return std::nullopt;
            }
        }
        GroupCommand c;
        c.kind = CommandKind::reconcile;
        c.lba = r.lba;
        c.blocks = static_cast<std::uint32_t>(r.blocks);
        c.payload.resize(static_cast<std::size_t>(r.blocks) * _block_size);
        c.crcs.resize(r.blocks);
        auto bad = _store->read(r.lba, c.payload, c.crcs);
        if (!bad || !bad->empty()) {
            return std::nullopt;
        }
        for (std::uint64_t i = 0; i < r.blocks; ++i) {
            const auto block = std::span{c.payload}.subspan(
                static_cast<std::size_t>(i) * _block_size, _block_size);
            if (!vouched(r.lba + i, block)) {
                return std::nullopt;
            }
            c.crcs[i] = ak::crc32c::of(block);
        }
        return c;
    }

    // Which of `blocks` are recorded lost (reads of them fail with
    // `io_error` instead of waiting for a repair that cannot come).
    [[nodiscard]] auto lost(std::span<const std::uint64_t> blocks) const
        -> std::vector<std::uint64_t> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return {};
        }
        return _store->lost_blocks(blocks).value_or(std::vector<std::uint64_t>{});
    }

    // A leader's reconcile command recording `r` lost on every member.
    [[nodiscard]] static auto lost_command(BlockRange r) -> GroupCommand {
        GroupCommand c;
        c.kind = CommandKind::zero;
        c.flags = command_flags::settles | command_flags::lost;
        c.lba = r.lba;
        c.blocks = static_cast<std::uint32_t>(r.blocks);
        return c;
    }

    // Scrub (task 12): reads [r) and returns the blocks that read bad and
    // are not already suspect or lost, for the caller to mark (a leader
    // with mark_unreadable, a follower with mark_suspect, which its leader
    // then reconciles from its own copy). Never-written blocks cost no
    // read. Errors are the store's (a failed store).
    [[nodiscard]] auto scrub(BlockRange r) const
        -> std::expected<std::vector<std::uint64_t>, StoreError> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::vector<std::uint64_t>{};
        }
        std::vector<std::uint64_t> found;
        const auto suspect = _store->suspect();
        for (auto at = r.lba; at < r.end();) {
            auto next = _store->next_written(at);
            if (!next) {
                return std::unexpected(next.error());
            }
            if (!next->has_value() || **next >= r.end()) {
                break;
            }
            at = **next;
            const auto n = std::min<std::uint64_t>(r.end() - at, GroupCommand::max_blocks);
            std::vector<std::byte> data(static_cast<std::size_t>(n) * _block_size);
            std::vector<std::uint32_t> crcs(n);
            auto bad = _store->read(at, data, crcs);
            if (!bad) {
                return std::unexpected(bad.error());
            }
            auto lost = _store->lost_blocks(*bad);
            if (!lost) {
                return std::unexpected(lost.error());
            }
            for (const auto b : *bad) {
                const bool known = std::ranges::find(*lost, b) != lost->end() ||
                                   std::ranges::any_of(suspect, [&](const BlockRange& s) {
                                       return overlaps(s, {b, 1});
                                   });
                if (!known) {
                    found.push_back(b);
                }
            }
            at += n;
        }
        return found;
    }

    // The ranges reads still wait on.
    [[nodiscard]] auto reconciling() const -> std::vector<BlockRange> {
        const std::lock_guard lock{_mu};
        return _reconciling;
    }

    // A leader that loses its term stops reconciling; the next one starts
    // over from the suspect ranges.
    auto end_reconcile() -> void {
        const std::lock_guard lock{_mu};
        _reconciling.clear();
        _remote_suspect.clear();
        _remote_todo.clear();
    }

    // Allocated bytes and status for reports.
    [[nodiscard]] auto written_blocks() const -> std::uint64_t {
        const std::lock_guard lock{_mu};
        return _store ? _store->written_blocks() : 0;
    }
    // Column chunks still awaiting their source (task 28b; 0 for a
    // witness and a volume with no source), for group_status.
    [[nodiscard]] auto unhydrated_chunks() const -> std::uint64_t {
        const std::lock_guard lock{_mu};
        return _store ? _store->unhydrated_chunks() : 0;
    }

    // ── hydration on the leader (task 28c) ─────────────────────────────────

    // Whether this replica's store tracks hydration (a sourced layout
    // applied), and its chunk in blocks (0 when not).
    [[nodiscard]] auto hydrating() const -> bool {
        const std::lock_guard lock{_mu};
        return _store && _store->hydrating();
    }
    [[nodiscard]] auto hydration_chunk_blocks() const -> std::uint64_t {
        const std::lock_guard lock{_mu};
        return _store && _store->hydrating() ? _store->hydration_chunk_blocks() : 0;
    }
    [[nodiscard]] auto hydrated(std::uint64_t chunk) const -> bool {
        const std::lock_guard lock{_mu};
        return !_store || _store->hydrated(chunk);
    }
    // BlockStore's wait rules for a column range (empty: nothing to wait
    // for, including when the store cannot say: the read or zero then
    // goes ahead and meets the store's own error).
    [[nodiscard]] auto read_waits_for(std::uint64_t column_lba, std::uint64_t blocks) const
        -> std::vector<std::uint64_t> {
        const std::lock_guard lock{_mu};
        if (!_store || !_store->hydrating()) {
            return {};
        }
        return _store->read_waits_for(column_lba, blocks).value_or(std::vector<std::uint64_t>{});
    }
    [[nodiscard]] auto zero_waits_for(std::uint64_t column_lba, std::uint64_t blocks) const
        -> std::vector<std::uint64_t> {
        const std::lock_guard lock{_mu};
        if (!_store || !_store->hydrating()) {
            return {};
        }
        return _store->zero_waits_for(column_lba, blocks);
    }
    [[nodiscard]] auto next_unhydrated(std::uint64_t from) const -> std::optional<std::uint64_t> {
        const std::lock_guard lock{_mu};
        return _store ? _store->next_unhydrated(from) : std::nullopt;
    }

private:
    // begin_reconcile()'s commands for `r` (lock held): written runs as
    // reconcile commands with this leader's content, unwritten runs as
    // settling zeros, bad blocks to needs_peer.
    auto plan_range(const BlockRange& r, std::uint32_t max_blocks, ReconcilePlan& plan)
        -> std::expected<void, StoreError> {
        constexpr auto unbounded = std::numeric_limits<std::size_t>::max();
        auto settle_zero = [&](std::uint64_t lba, std::uint64_t n) {
            while (n > 0) {
                const auto k = static_cast<std::uint32_t>(std::min<std::uint64_t>(n, max_blocks));
                GroupCommand z;
                z.kind = CommandKind::zero;
                z.flags = command_flags::settles;
                z.lba = lba;
                z.blocks = k;
                plan.commands.push_back(std::move(z));
                lba += k;
                n -= k;
            }
        };
        for (auto at = r.lba; at < r.end();) {
            // Skip what the store's metadata says was never written.
            auto next = _store->next_written(at);
            if (!next) {
                return std::unexpected(next.error());
            }
            const auto data_at = next->has_value() ? std::min(**next, r.end()) : r.end();
            if (data_at > at) {
                settle_zero(at, data_at - at);
                at = data_at;
                continue;
            }
            const auto n =
                static_cast<std::uint32_t>(std::min<std::uint64_t>(r.end() - at, max_blocks));
            std::vector<std::byte> data(static_cast<std::size_t>(n) * _block_size);
            std::vector<std::uint32_t> crcs(n);
            auto bad = _store->read(at, data, crcs);
            if (!bad) {
                return std::unexpected(bad.error());
            }
            // Blocks recorded lost travel as lost: no copy will mend them.
            auto lost = _store->lost_blocks(*bad);
            if (!lost) {
                return std::unexpected(lost.error());
            }
            // Runs of one kind: written (CRC set), unwritten (CRC 0), bad.
            std::uint32_t i = 0;
            while (i < n) {
                const auto lba = at + i;
                const bool is_bad = std::ranges::find(*bad, lba) != bad->end();
                if (is_bad && std::ranges::find(*lost, lba) != lost->end()) {
                    plan.commands.push_back(lost_command({lba, 1}));
                    ++i;
                    continue;
                }
                if (is_bad) {
                    plan.unreadable.push_back(lba);
                    block_store_format::add_range(plan.needs_peer, {lba, 1}, unbounded);
                    ++i;
                    continue;
                }
                const bool unwritten = crcs[i] == 0;
                auto j = i + 1;
                while (j < n && (crcs[j] == 0) == unwritten &&
                       std::ranges::find(*bad, at + j) == bad->end()) {
                    ++j;
                }
                if (unwritten) {
                    settle_zero(lba, j - i);
                } else {
                    GroupCommand c;
                    c.kind = CommandKind::reconcile;
                    c.lba = lba;
                    c.blocks = j - i;
                    const auto off = static_cast<std::size_t>(i) * _block_size;
                    c.payload.assign(
                        data.begin() + static_cast<std::ptrdiff_t>(off),
                        data.begin() + static_cast<std::ptrdiff_t>(
                                           off + (std::size_t{c.blocks} * _block_size)));
                    c.crcs.assign(crcs.begin() + i, crcs.begin() + j);
                    plan.payload_blocks += c.blocks;
                    plan.commands.push_back(std::move(c));
                }
                i = j;
            }
            at += n;
        }
        return {};
    }

    [[nodiscard]] auto is_suspect(std::uint64_t lba) const -> bool {
        return std::ranges::any_of(
            _store->suspect(), [&](const BlockRange& s) { return s.lba <= lba && lba < s.end(); });
    }

    // Whether every block of `s` within `r` is suspect only as unreadable.
    [[nodiscard]] auto only_unreadable(const BlockRange& s, const BlockRange& r) const -> bool {
        const auto from = std::max(s.lba, r.lba);
        const auto to = std::min(s.end(), r.end());
        if (from >= to) {
            return true;
        }
        // The store's unreadable ranges are disjoint and not adjacent, so
        // one of them holds the whole span or it is not only unreadable.
        return std::ranges::any_of(_store->unreadable(), [&](const BlockRange& u) {
            return u.lba <= from && to <= u.end();
        });
    }

    using Window = std::map<std::uint64_t, std::vector<std::byte>>;
    auto erase_window(Window::iterator first, Window::iterator last) -> void {
        for (auto it = first; it != last; ++it) {
            _window_bytes -= it->second.size();
        }
        _window.erase(first, last);
    }

    [[nodiscard]] static constexpr auto overlaps(const BlockRange& a, const BlockRange& b) noexcept
        -> bool {
        return a.lba < b.end() && b.lba < a.end();
    }

    // Writes a command's blocks (data replica; lock held).
    auto store_command(const GroupCommand& c) -> void {
        if ((c.flags & command_flags::restored) != 0) {
            const std::array<BlockRange, 1> r{{{c.lba, c.blocks}}};
            forget_unreadable(r[0]);
            if (!_store->add_suspect(r)) {
                throw StripeGroupError("khold: recording suspect ranges failed");
            }
            block_store_format::add_range(_missed, r[0], std::numeric_limits<std::size_t>::max());
        }
        std::expected<void, StoreError> r;
        switch (c.kind) {
            case CommandKind::write:
            case CommandKind::reconcile:
                r = _store->write(c.lba, c.payload, c.crcs);
                break;
            case CommandKind::hydrate: {
                auto filled = _store->hydrate(c.lba, c.payload, c.crcs);
                if (!filled) {
                    r = std::unexpected(filled.error());
                }
                break;
            }
            case CommandKind::zero:
                if ((c.flags & command_flags::lost) != 0) {
                    r = _store->mark_lost(c.lba, c.blocks);
                } else {
                    r = _store->zero(c.lba, c.blocks);
                }
                break;
            case CommandKind::layout:
            case CommandKind::cut:
            case CommandKind::cut_done:
            case CommandKind::hydrated:  // at apply: see apply()
                break;
        }
        if (!r) {
            // bad_crc (damaged in transit) refuses this append only; the
            // leader sends it again. Anything else is the store failing.
            throw StripeGroupError(std::string{"khold: storing a command failed: "} +
                                   to_string(r.error()));
        }
    }

    // A `cut` entry reaching a data replica (lock held): the store opens
    // the cut at the entry's index, before any later entry is stored.
    // Without tracking (no layout yet) there is nothing to cut; the
    // upload then finds no frozen view and the cut fails.
    auto begin_cut(const GroupCommand& c, std::uint64_t index) -> void {
        const auto body = cut_body(c);
        if (!body || !_store->tracking()) {
            return;
        }
        const auto kind = body->kind == CutCommandKind::clone ? CutKind::clone : CutKind::snapshot;
        if (auto r = _store->begin_cut(body->cut_id, index, kind); !r) {
            if (r.error() == StoreError::bad_request) {
                return;  // four cuts open already: this one fails at upload
            }
            throw StripeGroupError("khold: opening a cut failed");
        }
    }

    // `cut` and `cut_done` applied (lock held): every member, witness
    // included, keeps the open cuts and the group's base, which group
    // snapshots carry; data replicas end the cut in their store.
    auto apply_cut(const GroupCommand& c, std::uint64_t index) -> void {
        if (c.kind == CommandKind::cut) {
            if (const auto body = cut_body(c);
                body && (_open_cuts.contains(body->cut_id) || _open_cuts.size() < max_open_cuts)) {
                _open_cuts.try_emplace(body->cut_id, OpenCut{index, body->kind});
                // Which chunks were still to hydrate when the cut was taken:
                // every entry before it has applied now (see
                // BlockStore::capture_cut_hydration). A store that fails
                // here fails the group, which the leader's checks see.
                if (_store && _store->tracking()) {
                    (void)_store->capture_cut_hydration(body->cut_id);
                }
            }
            return;
        }
        const auto done = cut_done_body(c);
        if (!done) {
            return;
        }
        const auto erased = _open_cuts.erase(done->cut_id);
        if (done->outcome == CutOutcome::ok && erased != 0) {
            _base = {done->cut_id, done->part};
        }
        if (_store && _store->tracking() &&
            !_store->end_cut(done->cut_id, done->outcome == CutOutcome::ok)) {
            throw StripeGroupError("khold: ending a cut failed");
        }
    }

    // Applies a layout frame from the log (lock held). Older epochs are
    // ignored: two leaders' proposals can commit out of epoch order.
    auto apply_layout(std::span<const std::byte> frame) -> void {
        auto l = proto::decode_volume_layout(frame);
        if (!l) {
            return;
        }
        if (_layout && l->epoch <= _layout->epoch) {
            return;
        }
        auto g = ColumnGeometry::of(*l, _group_id);
        if (!g) {
            return;
        }
        _geometry = g;
        // The first layout gives the chunk size: the source's chunk for a
        // volume made from one (the codec bounds it by SU, and the
        // snapshot geometry uses the same, SnapshotGeometry::of), else
        // min(1 MiB, SU).
        const auto chunk = l->source ? (std::uint64_t{1} << l->source->chunk_shift) / _block_size
                                     : std::min(g->unit_blocks(), max_chunk_bytes / _block_size);
        if (_store && !_store->tracking()) {
            // A member without a base yet counts every chunk changed (its
            // first cut uploads all it holds; holes are skipped then). A
            // failure fails the store, which the leader's checks see.
            (void)_store->enable_changes(chunk, true);
        }
        if (_store && l->source && !_store->hydrating()) {
            // Task 28c: a sourced volume's replica starts with every chunk
            // unhydrated. The leader proposes `hydrated` entries for the
            // source's holes as it finds them. A replica added later starts
            // the same way, then takes the chunks already hydrated from the
            // group snapshot it installs (restore_snapshot): re-fetching
            // them is not harmless, since hydrate fills blocks the guest
            // zeroed after the chunk was hydrated.
            // Chunks wholly past the column (a store larger than its
            // column) hold nothing to fetch and start hydrated.
            const auto chunks = snapshot_format::chunk_count(
                _store->capacity_blocks(), static_cast<std::uint8_t>(std::countr_zero(chunk)));
            std::vector<std::uint8_t> start(snapshot_format::bitmap_bytes(chunks), 0);
            for (auto c = (g->column_blocks() + chunk - 1) / chunk; c < chunks; ++c) {
                snapshot_format::set_bit(start, c);
            }
            (void)_store->enable_hydration(chunk, start);
        }
        _layout = std::move(*l);
        _layout_frame.assign(frame.begin(), frame.end());
        _qos.configure(*_layout, GroupQos::clock::now());
    }

    mutable std::mutex _mu;
    std::atomic<bool> _log_failed{false};
    std::uint64_t _group_id;
    std::uint32_t _block_size;
    std::unique_ptr<BlockStore> _store;  // null on a witness
    std::uint64_t _applied{0};
    std::function<void(std::chrono::nanoseconds)> _sync_observer;
    std::map<std::uint64_t, BlockRange> _pending;
    // Per region of _region_blocks blocks: the newest applied entry that
    // wrote it (see set_region_blocks).
    std::uint32_t _region_blocks{default_region_blocks};
    std::map<std::uint64_t, std::uint64_t> _region_written;
    // The snapshot just installed from a leader, until the node either
    // keeps its log past it (release_before) or discards it (on_truncate).
    struct Installed {
        std::uint64_t index{0};
        std::vector<BlockRange> added;
    };
    std::optional<Installed> _installed;
    // Suspect ranges this replica missed and is being rebuilt in from the
    // leader (rebuilding_blocks()); in memory only.
    std::vector<BlockRange> _missed;
    // Ranges of truncated entries and the truncation point: a reconcile
    // below it does not settle them (apply()). Dropped once applied past.
    std::vector<std::pair<BlockRange, std::uint64_t>> _settle_floor;
    // The store's apply mark when this process opened it.
    std::uint64_t _replayed_through{0};                       // appended, not applied
    std::map<std::uint64_t, std::vector<std::byte>> _window;  // payloads by index
    std::size_t _window_bytes{0};
    std::size_t _window_limit{default_window_limit};
    std::vector<BlockRange> _witness_suspect;
    std::vector<BlockRange> _remote_suspect;
    std::vector<BlockRange> _remote_todo;  // reported, not yet reconciled
    std::vector<BlockRange> _reconciling;
    // Blocks a restart could not read, with the CRC their newest entry
    // gave them then (recover_suspect); in memory, rebuilt each restart.
    std::map<std::uint64_t, std::uint32_t> _unverified;
    static constexpr std::size_t max_open_cuts = snapshot_format::max_open_cuts;
    std::map<std::uint64_t, OpenCut> _open_cuts;
    CutBase _base;
    std::optional<proto::VolumeLayout> _layout;
    std::vector<std::byte> _layout_frame;
    std::optional<ColumnGeometry> _geometry;
    GroupQos _qos;
};

// ---------------------------------------------------------------------------
// Adaptors for kythira::node.

// The append sink (include/raft/append_sink.hpp) over a StripeGroup, for
// any log entry type with command(), index() and a settable `_command`.
template<typename LogEntry> class StripeGroupSink {
public:
    explicit StripeGroupSink(std::shared_ptr<StripeGroup> group) : _group{std::move(group)} {}

    auto on_append(const LogEntry& e) -> LogEntry {
        LogEntry d = e;
        d._command = _group->on_append(e.index(), e.command());
        return d;
    }
    // Every descriptor the log keeps has its payload: barriers sync the
    // store before the log, and entries past the apply mark are suspect
    // after a restart anyway (StripeGroup::recover_suspect). Recovery must
    // never truncate a committed entry whose blocks a later one rewrote.
    auto has_payload(const LogEntry& /*stored*/) -> bool { return true; }
    auto rehydrate(const LogEntry& stored) -> std::optional<LogEntry> {
        LogEntry full = stored;
        full._command = _group->rehydrate(stored.index(), stored.command());
        return full;
    }
    auto describe(const LogEntry& e) -> LogEntry {
        LogEntry d = e;
        d._command = _group->describe(e.command());
        return d;
    }
    auto sync() -> void { _group->sync(); }
    auto on_truncate(std::uint64_t index) -> void { _group->on_truncate(index); }
    auto release_before(std::uint64_t index) -> void { _group->release_before(index); }
    // append_sink_persistence: the log engine refused a write.
    auto on_log_failure() -> void { _group->mark_log_failed(); }

    [[nodiscard]] auto group() const -> const std::shared_ptr<StripeGroup>& { return _group; }

private:
    std::shared_ptr<StripeGroup> _group;
};

// The node's state machine over a StripeGroup.
class StripeGroupStateMachine {
public:
    StripeGroupStateMachine() = default;
    explicit StripeGroupStateMachine(std::shared_ptr<StripeGroup> group)
        : _group{std::move(group)} {}

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        if (_group) {
            _group->apply(command, index);
        }
        return {};
    }
    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        return _group ? _group->snapshot_state() : std::vector<std::byte>{};
    }
    auto restore_from_snapshot(const std::vector<std::byte>& state, std::uint64_t index) -> void {
        if (_group && !state.empty()) {
            _group->restore_snapshot(state, index);
        }
    }

    [[nodiscard]] auto group() const -> const std::shared_ptr<StripeGroup>& { return _group; }

private:
    std::shared_ptr<StripeGroup> _group;
};

}  // namespace kythira::khold
