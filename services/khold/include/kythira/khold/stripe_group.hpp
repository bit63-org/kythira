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
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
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

    [[nodiscard]] auto group_id() const noexcept -> std::uint64_t { return _group_id; }
    [[nodiscard]] auto block_size() const noexcept -> std::uint32_t { return _block_size; }
    [[nodiscard]] auto is_witness() const noexcept -> bool { return !_store; }
    [[nodiscard]] auto failed() const -> bool {
        const std::lock_guard lock{_mu};
        return _store && _store->failed();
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
        std::vector<std::byte> block(_block_size);
        std::array<std::uint32_t, 1> crc{};
        for (const auto& [lba, want] : expect) {
            bool good = false;
            if (want) {
                auto bad = _store->read(lba, block, crc);
                good = bad && bad->empty() && ak::crc32c::of(block) == *want;
            }
            if (!good) {
                block_store_format::add_range(ranges, {lba, 1},
                                              std::numeric_limits<std::size_t>::max());
            }
        }
        if (!ranges.empty() && !_store->add_suspect(ranges)) {
            throw StripeGroupError("khold: recording suspect ranges failed");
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
    auto forget_unreadable(const BlockRange& r) -> void {
        _unreadable.erase(_unreadable.lower_bound(r.lba), _unreadable.lower_bound(r.end()));
    }

public:
    auto release_before(std::uint64_t index) -> void {
        const std::lock_guard lock{_mu};
        erase_window(_window.begin(), _window.lower_bound(index));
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
        if (c && c->kind == CommandKind::reconcile) {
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

    // A group snapshot: the applied index and the newest layout frame.
    [[nodiscard]] auto snapshot_state() const -> std::vector<std::byte> {
        const std::lock_guard lock{_mu};
        std::vector<std::byte> out;
        ak::wire::Writer w{out};
        w.le64(_applied);
        w.le32(static_cast<std::uint32_t>(_layout_frame.size()));
        w.bytes(_layout_frame);
        return out;
    }

    // Installed from a leader's snapshot: entries this member never saw are
    // gone from the log, so a data replica's whole column is suspect until
    // reconciled (task 10 replaces this with a rebuild by region copy).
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
        _pending.clear();
        erase_window(_window.begin(), _window.end());
        _unreadable.clear();
        _applied = std::max(index, *applied);
        if (!frame->empty()) {
            _layout.reset();
            apply_layout(*frame);
        }
        if (_store) {
            const std::array<BlockRange, 1> all{{{0, _store->capacity_blocks()}}};
            if (!_store->add_suspect(all)) {
                throw StripeGroupError("khold: recording suspect ranges failed");
            }
            _store->set_apply_mark(_applied);
        }
    }

    // ── layouts ─────────────────────────────────────────────────────────────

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
    // as mark_suspect, and remembered in memory as suspect only because
    // they would not read. The content of such a block was current when
    // the leader read it, and stays current while this member applies
    // every entry, so once it reads back clean against its stored CRC it
    // may settle the range (reread() on a leader, copy_out() on a peer),
    // even when the other data replica's copy is suspect too. Any other
    // reason to suspect the block (a truncated entry, a restored payload,
    // a snapshot, a restart) forgets it. A CRC mismatch never reads clean.
    [[nodiscard]] auto mark_unreadable(std::span<const std::uint64_t> blocks) -> bool {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return true;
        }
        std::vector<BlockRange> ranges;
        for (const auto b : blocks) {
            block_store_format::add_range(ranges, {b, 1}, std::numeric_limits<std::size_t>::max());
        }
        if (!_store->add_suspect(ranges)) {
            return false;
        }
        _unreadable.insert(blocks.begin(), blocks.end());
        return true;
    }

    // A new leader adds what a member reported.
    auto add_member_suspect(std::span<const BlockRange> ranges) -> void {
        const std::lock_guard lock{_mu};
        for (const auto& r : ranges) {
            block_store_format::add_range(_remote_suspect, r, block_store_format::max_suspect);
        }
    }

    // On election: the union of this leader's suspect ranges, its members'
    // and its own unapplied entries' ranges is under reconcile from now on
    // (reads there answer `repairing`). Returns the reconcile commands
    // carrying this leader's current content where that content is known
    // good, at most `max_blocks` blocks each. Its own suspect blocks, and
    // any it cannot read correctly, are not: a crash may have torn or
    // rolled them back, so they are listed in `needs_peer`, to be copied
    // from a data member whose log matches this leader's and whose blocks
    // are not suspect (peer_reconcile()). They stay under reconcile until
    // then. `unreadable` lists the blocks among them that read bad here.
    struct ReconcilePlan {
        std::vector<GroupCommand> commands;
        std::vector<BlockRange> needs_peer;
        std::vector<std::uint64_t> unreadable;
    };
    [[nodiscard]] auto begin_reconcile(std::uint32_t max_blocks = GroupCommand::max_blocks)
        -> std::expected<ReconcilePlan, StoreError> {
        const std::lock_guard lock{_mu};
        if (!_store) {
            return std::unexpected(StoreError::bad_request);
        }
        constexpr auto unbounded = std::numeric_limits<std::size_t>::max();
        const std::vector<BlockRange> own = _store->suspect();
        std::vector<BlockRange> all = own;
        std::vector<BlockRange> from_here;
        auto merge = [&](const BlockRange& r) {
            block_store_format::add_range(all, r, unbounded);
            block_store_format::add_range(from_here, r, unbounded);
        };
        for (const auto& r : _remote_suspect) {
            merge(r);
        }
        for (const auto& [_, r] : _pending) {
            merge(r);
        }
        for (const auto& r : own) {
            block_store_format::remove_range(from_here, r);
        }
        _remote_suspect.clear();
        ReconcilePlan plan;
        plan.needs_peer = own;
        for (const auto& r : from_here) {
            for (auto at = r.lba; at < r.end();) {
                const auto n = static_cast<std::uint32_t>(
                    std::min<std::uint64_t>(r.end() - at, std::max<std::uint32_t>(max_blocks, 1)));
                GroupCommand c;
                c.kind = CommandKind::reconcile;
                c.lba = at;
                c.blocks = n;
                c.payload.resize(static_cast<std::size_t>(n) * _block_size);
                c.crcs.resize(n);
                auto bad = _store->read(at, c.payload, c.crcs);
                if (!bad) {
                    return std::unexpected(bad.error());
                }
                for (std::uint32_t i = 0; i < n; ++i) {
                    // A never-written block reads with CRC 0: give it its
                    // real checksum so the command is self-consistent.
                    c.crcs[i] = ak::crc32c::of(std::span{c.payload}.subspan(
                        static_cast<std::size_t>(i) * _block_size, _block_size));
                }
                if (bad->empty()) {
                    plan.commands.push_back(std::move(c));
                } else {
                    // Split around the bad blocks: they need a peer.
                    plan.unreadable.insert(plan.unreadable.end(), bad->begin(), bad->end());
                    for (const auto lba : *bad) {
                        block_store_format::add_range(plan.needs_peer, {lba, 1}, unbounded);
                    }
                    std::uint64_t run = at;
                    for (std::uint64_t b = at; b <= at + n; ++b) {
                        const bool is_bad = b < at + n && std::ranges::find(*bad, b) != bad->end();
                        if (b == at + n || is_bad) {
                            if (b > run) {
                                GroupCommand part;
                                part.kind = CommandKind::reconcile;
                                part.lba = run;
                                part.blocks = static_cast<std::uint32_t>(b - run);
                                const auto off = static_cast<std::size_t>(run - at) * _block_size;
                                part.payload.assign(
                                    c.payload.begin() + static_cast<std::ptrdiff_t>(off),
                                    c.payload.begin() +
                                        static_cast<std::ptrdiff_t>(
                                            off + (part.blocks * std::size_t{_block_size})));
                                part.crcs.assign(
                                    c.crcs.begin() + static_cast<std::ptrdiff_t>(run - at),
                                    c.crcs.begin() + static_cast<std::ptrdiff_t>(b - at));
                                plan.commands.push_back(std::move(part));
                            }
                            run = b + 1;
                        }
                    }
                }
                at += n;
            }
        }
        _reconciling = all;
        return plan;
    }

    // On a data member asked for a leader's `needs_peer` range: a reconcile
    // command carrying this member's content of `r`, or nothing when any of
    // it reads bad here or is suspect for a reason other than a read that
    // failed (mark_unreadable). The caller must first make sure this
    // member's log matches the leader's (same last index and term), so its
    // in-place content is the leader's log's.
    [[nodiscard]] auto copy_out(BlockRange r) const -> std::optional<GroupCommand> {
        const std::lock_guard lock{_mu};
        if (!_store || r.blocks == 0 || r.blocks > GroupCommand::max_blocks) {
            return std::nullopt;
        }
        for (const auto& s : _store->suspect()) {
            if (overlaps(s, r) && !only_unreadable(s, r)) {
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
            c.crcs[i] = ak::crc32c::of(std::span{c.payload}.subspan(
                static_cast<std::size_t>(i) * _block_size, _block_size));
        }
        return c;
    }

    // On a leader, for its own suspect blocks: a reconcile command carrying
    // them if every one is suspect only because it would not read
    // (mark_unreadable) and now reads back clean. A block suspect for any
    // other reason (a crash, a truncated entry) may be stale and needs a
    // peer. Nothing while an unapplied entry overlaps the range: its
    // content is still moving.
    [[nodiscard]] auto reread(BlockRange r) const -> std::optional<GroupCommand> {
        const std::lock_guard lock{_mu};
        if (!_store || r.blocks == 0 || r.blocks > GroupCommand::max_blocks) {
            return std::nullopt;
        }
        if (!only_unreadable(r, r)) {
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
            c.crcs[i] = ak::crc32c::of(std::span{c.payload}.subspan(
                static_cast<std::size_t>(i) * _block_size, _block_size));
        }
        return c;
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
    }

    // Allocated bytes and status for reports.
    [[nodiscard]] auto written_blocks() const -> std::uint64_t {
        const std::lock_guard lock{_mu};
        return _store ? _store->written_blocks() : 0;
    }

private:
    // Whether every block of `s` within `r` is suspect only as unreadable.
    [[nodiscard]] auto only_unreadable(const BlockRange& s, const BlockRange& r) const -> bool {
        const auto from = std::max(s.lba, r.lba);
        const auto to = std::min(s.end(), r.end());
        for (auto b = from; b < to; ++b) {
            if (!_unreadable.contains(b)) {
                return false;
            }
        }
        return true;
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
                r = _store->zero(c.lba, c.blocks);
                break;
            case CommandKind::layout:
                break;
        }
        if (!r) {
            // bad_crc (damaged in transit) refuses this append only; the
            // leader sends it again. Anything else is the store failing.
            throw StripeGroupError(std::string{"khold: storing a command failed: "} +
                                   to_string(r.error()));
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
        _layout = std::move(*l);
        _layout_frame.assign(frame.begin(), frame.end());
        _qos.configure(*_layout, GroupQos::clock::now());
    }

    mutable std::mutex _mu;
    std::uint64_t _group_id;
    std::uint32_t _block_size;
    std::unique_ptr<BlockStore> _store;  // null on a witness
    std::uint64_t _applied{0};
    std::function<void(std::chrono::nanoseconds)> _sync_observer;
    std::map<std::uint64_t, BlockRange> _pending;
    // Ranges of truncated entries and the truncation point: a reconcile
    // below it does not settle them (apply()). Dropped once applied past.
    std::vector<std::pair<BlockRange, std::uint64_t>> _settle_floor;
    // The store's apply mark when this process opened it.
    std::uint64_t _replayed_through{0};                       // appended, not applied
    std::map<std::uint64_t, std::vector<std::byte>> _window;  // payloads by index
    std::size_t _window_bytes{0};
    std::set<std::uint64_t> _unreadable;  // see mark_unreadable()
    std::size_t _window_limit{default_window_limit};
    std::vector<BlockRange> _witness_suspect;
    std::vector<BlockRange> _remote_suspect;
    std::vector<BlockRange> _reconciling;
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
