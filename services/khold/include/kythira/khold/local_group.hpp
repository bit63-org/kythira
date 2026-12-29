// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A stripe group as the gateway function on the same node reaches it
// (.kiro/specs/khold-block-service/ task 9; design "Gateway and the
// co-located path"; Requirement 14.2).
//
// LocalGroup is the in-process interface: the gateway hands it one part
// (a request already inside one stripe unit of this group) and gets the
// answer back through a callback, with no extra hop. RaftLocalGroup is the
// implementation over a Raft node and its StripeGroup, and carries the
// leader's duties the data path depends on:
//
//   - writes, zeroes and hydrate writes become log commands; the answer
//     is `ok` at commit, `io_suspended` when the proposal's outcome is
//     unknown (it may still commit, so the initiator resends);
//   - a read confirms leadership (`read_barrier`: the lease when the group
//     holds one, else a ReadIndex round), waits out overlapping
//     uncommitted writes, reads, and answers only if this node still
//     leads in the same term, since another leader's entries could
//     otherwise have reached the store meanwhile;
//   - after an election, and whenever a member reports suspect ranges,
//     the leader reconciles them before serving reads or writes there:
//     its own known-good content goes into the log as `reconcile`
//     commands, and its own suspect blocks are copied from an up-to-date
//     data member through `PeerCopy` (the node fetches them; task 13).
//     Writes to a range under reconcile answer `repairing` like reads: a
//     reconcile command built before such a write but appended after it
//     would roll it back;
//   - a block that reads bad (EIO or CRC mismatch) becomes suspect, the
//     read answers `repairing`, and the next reconcile copies the block
//     from a peer (Requirement 9.4; the initiator's retry then succeeds).
//     A block suspect only because it would not read settles from the
//     leader's own copy, or a peer's, once it reads back clean
//     (StripeGroup::mark_unreadable): with both copies unreadable for a
//     while, nothing else could;
//   - when the block store fails (EIO on a write, metadata or fsync), the
//     member reports `media_error`, refuses every part with `not_leader`,
//     hands leadership to the other data member if it leads, and never
//     campaigns again (`node::set_campaign_suppressed`) while it lives:
//     it keeps voting and replicating its log (Requirement 9.3);
//   - fail-slow (Requirement 9.5, fail_slow.hpp): the leader times its own
//     store syncs and its followers' data acknowledgements; a data
//     follower judged slow is held lagging (node::hold_lagging) so writes
//     stop waiting for it, a slow leader hands leadership to the other
//     data member, and each verdict is reported as `fail_slow`.
//
//   - snapshot cuts (task 27d; design "The cut"): between a prepare and
//     its commit, abort or timeout, the leader holds every `ok` answer
//     (writes and reads) instead of giving it, while its `cut` marker
//     commits; see prepare_cut().
//
// Threading: every member function runs on the owner's driving thread.
// Raft futures complete on other threads; their callbacks hand their work
// to `Post`, which must queue it for that thread and must stay callable
// (dropping the work if the owner is gone) until every future settles.
// The queued work holds only a weak reference to the group.

#include "kythira/khold/fail_slow.hpp"
#include "kythira/khold/group_command.hpp"
#include "kythira/khold/khold_proto.hpp"
#include "kythira/khold/node_id.hpp"
#include "kythira/khold/stripe_group.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <type_traits>
#include <span>
#include <utility>
#include <vector>

namespace kythira::khold {

// Who leads the group as this member sees it.
struct Leadership {
    bool leading{false};
    std::uint64_t term{0};
    std::uint64_t leader_server{0};  // 0: unknown
};

// One part of a request: a header naming a range inside one stripe unit of
// the group, and for writes its blocks and their CRCs.
struct Part {
    proto::HoldV2Header header;
    std::vector<std::byte> data;
    std::vector<std::uint32_t> crcs;
};

struct PartResult {
    proto::HoldV2Status status{proto::HoldV2Status::ok};
    std::uint64_t term{0};  // the term the answer was given in
    std::vector<std::byte> data;
    std::vector<std::uint32_t> crcs;
};

using PartDone = std::function<void(PartResult)>;

class LocalGroup {
public:
    LocalGroup() = default;
    LocalGroup(const LocalGroup&) = delete;
    LocalGroup(LocalGroup&&) = delete;
    auto operator=(const LocalGroup&) -> LocalGroup& = delete;
    auto operator=(LocalGroup&&) -> LocalGroup& = delete;
    virtual ~LocalGroup() = default;

    [[nodiscard]] virtual auto group_id() const -> std::uint64_t = 0;
    // The layout this member has applied; nullopt before the first.
    [[nodiscard]] virtual auto layout() const -> std::optional<proto::VolumeLayout> = 0;
    [[nodiscard]] virtual auto leadership() const -> Leadership = 0;
    // Serves one part. `done` runs exactly once, on the driving thread,
    // possibly before serve returns.
    virtual auto serve(Part part, PartDone done) -> void = 0;
    // One turn of the driving loop: leader duties, waiting reads.
    virtual auto tick() -> void = 0;
};

// The CRC32C of each block of `data`, as BlockData carries them.
[[nodiscard]] inline auto block_crcs(std::span<const std::byte> data, std::uint32_t block_size)
    -> std::vector<std::uint32_t> {
    std::vector<std::uint32_t> out;
    out.reserve(data.size() / block_size);
    for (std::size_t at = 0; at + block_size <= data.size(); at += block_size) {
        out.push_back(ak::crc32c::of(data.subspan(at, block_size)));
    }
    return out;
}

// Fetches a reconcile command carrying a data member's content of `range`
// (StripeGroup::copy_out_checked on a member whose log matches the
// leader's), or none if no such member can supply it now, flagged
// `corrupt` when every data member that could answer holds a copy that
// reads bad. `done` may run on any thread; RaftLocalGroup posts it.
using PeerCopyResult = StripeGroup::PeerCopyResult;
using PeerCopy = std::function<void(BlockRange range, std::function<void(PeerCopyResult)> done)>;
using Post = std::function<void(std::function<void()>)>;

// What a member reports about its group (antikythera's `group_fault`
// report; task 13's node sends it to helm, which fills `slot`).
using FaultReport = std::function<void(proto::GroupFault)>;

// How a leader answers the cut ops (prepare_cut, commit_cut, abort_cut).
enum class CutStatus : std::uint8_t {
    ok,
    not_leader,  // not the leader, or no longer in the prepare's term
    busy,        // another cut is being prepared
    failed,      // the marker did not commit, the hold timed out, or the
                 // cut was given up: the controller aborts and retries
};
struct CutAnswer {
    CutStatus status{CutStatus::failed};
    std::uint64_t term{0};
    std::uint64_t index{0};  // the marker's log index (prepare, ok)
};
using CutDone = std::function<void(CutAnswer)>;

struct RaftLocalGroupOptions {
    // How long a proposal or a leadership check may take before the part
    // answers `io_suspended` (writes) or `not_leader` (reads).
    std::chrono::milliseconds attempt_timeout{std::chrono::milliseconds{1000}};
    // Between reconcile rounds that left blocks waiting for a peer.
    std::chrono::milliseconds reconcile_retry{std::chrono::milliseconds{50}};
    // How long a failed leader tries to hand leadership over before it
    // simply steps down (its followers then elect after their timeout).
    std::chrono::milliseconds handover_timeout{std::chrono::milliseconds{1000}};
    // Rebuild and region-copy pacing (Requirement 10.3): what members
    // report suspect is reconciled `rebuild_chunk_bytes` at a time, and the
    // payload those rounds carry stays under `rebuild_rate` bytes per
    // second. Sparse ranges travel as settling zeros and cost nothing.
    std::uint64_t rebuild_chunk_bytes{std::uint64_t{4} << 20U};
    std::uint64_t rebuild_rate{std::uint64_t{200} << 20U};
    FaultReport report;
    // Fail-slow detection (Requirement 9.5); nothing turns it off. The
    // leader holds a slow data follower lagging, hands leadership over
    // when it is the slow one, and reports `fail_slow` either way.
    std::optional<FailSlowOptions> fail_slow{FailSlowOptions{}};
    // Between membership steps that were refused or failed (the leader
    // retries the same step; a learner not yet caught up waits as long).
    std::chrono::milliseconds membership_retry{std::chrono::milliseconds{100}};
    // Requirement 8.4: a block that reads bad here and on every other data
    // member for this long is lost: recorded so on every member, reported
    // `checksum_unrepairable`, and its reads fail with `io_error` until it
    // is written again. The wait lets a drive that refused a read for a
    // moment (a remapped sector) answer again before giving up.
    std::chrono::milliseconds unrepairable_after{std::chrono::milliseconds{2000}};
};

// `Node` is a kythira::node whose state machine is StripeGroupStateMachine
// and whose append sink is StripeGroupSink over the same StripeGroup. The
// owner keeps the node alive while this object lives.
template<typename Node>
class RaftLocalGroup final : public LocalGroup,
                             public std::enable_shared_from_this<RaftLocalGroup<Node>> {
public:
    using clock = std::chrono::steady_clock;

    RaftLocalGroup(Node& node, std::shared_ptr<StripeGroup> group, Post post, PeerCopy peer_copy,
                   RaftLocalGroupOptions options = {})
        : _node{node},
          _group{std::move(group)},
          _post{std::move(post)},
          _peer_copy{std::move(peer_copy)},
          _options{options} {
        if (_options.fail_slow) {
            _slow = std::make_shared<FailSlowDetector>(*_options.fail_slow);
            const auto self = self_id();
            _group->set_sync_observer([slow = _slow, self](std::chrono::nanoseconds d) {
                slow->record(self, d, clock::now());
            });
            _node.set_append_ack_observer(
                [slow = _slow](const node_id& member, std::chrono::nanoseconds d) {
                    slow->record(to_server_id(member), d, clock::now());
                });
        }
    }

    [[nodiscard]] auto group_id() const -> std::uint64_t override { return _group->group_id(); }
    [[nodiscard]] auto layout() const -> std::optional<proto::VolumeLayout> override {
        return _group->layout();
    }
    [[nodiscard]] auto leadership() const -> Leadership override {
        Leadership l;
        l.leading = _node.is_leader() && !_group->is_witness();
        l.term = _node.get_current_term();
        if (l.leading) {
            l.leader_server = self_id();
        } else if (const auto k = _node.known_leader()) {
            l.leader_server = to_server_id(*k);
        }
        return l;
    }
    [[nodiscard]] auto group() const -> const std::shared_ptr<StripeGroup>& { return _group; }

    // This leader has reconciled everything it found in its current term.
    [[nodiscard]] auto settled() const -> bool {
        return !_reconciling && _reconciled_term == _node.get_current_term();
    }

    // A member reported suspect ranges (task 13's node relays them): the
    // leader reconciles them on its next turn.
    auto report_member_suspect(std::span<const BlockRange> ranges) -> void {
        if (ranges.empty()) {
            return;
        }
        _group->add_member_suspect(ranges);
        _member_reported = true;
    }
    // The same, naming the member: a data learner is promoted only once it
    // has reported a clean column since it was added.
    auto report_member_suspect(std::uint64_t member, std::span<const BlockRange> ranges) -> void {
        _member_clean[member] = ranges.empty();
        report_member_suspect(ranges);
    }

    // Scrub (task 12): reads one range of this member's column, as the
    // node's ScrubScheduler hands it out. Blocks that read bad become
    // suspect: on the leader as unreadable, so its next reconcile mends
    // them from a peer (or records them lost if no copy reads clean); on a
    // follower as plain suspect ranges, which reach the leader like any
    // member's and are rewritten from its copy. Returns how many it found.
    auto scrub(BlockRange r) -> std::size_t {
        if (_group->is_witness() || _store_failed || _group->failed()) {
            return 0;
        }
        auto found = _group->scrub(r);
        if (!found || found->empty()) {
            return 0;
        }
        if (_node.is_leader()) {
            (void)_group->mark_unreadable(*found);
        } else {
            std::vector<BlockRange> ranges;
            for (const auto b : *found) {
                ranges.push_back({b, 1});
            }
            (void)_group->mark_suspect(ranges);
        }
        return found->size();
    }

    auto serve(Part part, PartDone done) -> void override {
        const auto& h = part.header;
        const auto term = _node.get_current_term();
        const auto answer = [&](proto::HoldV2Status s) { done(PartResult{s, term, {}, {}}); };
        if (!_node.is_leader() || _group->is_witness() || _store_failed || _group->failed()) {
            answer(proto::HoldV2Status::not_leader);
            return;
        }
        const bool changes = h.opcode != proto::HoldV2Opcode::read;
        const bool hydrate = (h.flags & proto::hold_flags::hydrate) != 0;
        // Attachment 0 is a copier's (the gateway admits nobody else
        // without one): its reads and hydrate writes, during a migration.
        const auto access =
            h.attachment_id == 0 &&
                    (!changes || (hydrate && h.opcode == proto::HoldV2Opcode::write))
                ? Access::copy
            : changes ? Access::write
                      : Access::read;
        const auto admitted = _group->admit(h.epoch, h.attachment_id, h.generation, access);
        if (admitted != proto::HoldV2Status::ok) {
            answer(admitted);
            return;
        }
        const auto geo = _group->geometry();
        const auto col = geo ? geo->to_column(h.lba, h.blocks) : std::nullopt;
        if (!col) {
            answer(proto::HoldV2Status::range);
            return;
        }
        const auto bytes = std::uint64_t{h.blocks} * _group->block_size();
        if (_group->qos_admit(clock::now(), bytes)) {
            answer(proto::HoldV2Status::throttled);
            return;
        }
        switch (h.opcode) {
            case proto::HoldV2Opcode::read:
                start_read(h, *col, term, std::move(done));
                return;
            case proto::HoldV2Opcode::write:
            case proto::HoldV2Opcode::write_zeroes:
            case proto::HoldV2Opcode::discard:
                break;
            default:
                answer(proto::HoldV2Status::bad_request);
                return;
        }
        if (_group->read_gate(*col, h.blocks).status == proto::HoldV2Status::repairing) {
            answer(proto::HoldV2Status::repairing);
            return;
        }
        GroupCommand c;
        c.lba = *col;
        c.blocks = h.blocks;
        c.generation = h.generation;
        c.epoch = h.epoch;
        c.attachment_id = h.attachment_id;
        if (h.opcode == proto::HoldV2Opcode::write) {
            if (part.data.size() != bytes || part.crcs.size() != h.blocks ||
                block_crcs(part.data, _group->block_size()) != part.crcs) {
                answer(proto::HoldV2Status::checksum);
                return;
            }
            if (!_group->check_space(*col, h.blocks)) {
                answer(proto::HoldV2Status::no_space);
                return;
            }
            const bool hydrate = (h.flags & proto::hold_flags::hydrate) != 0;
            c.kind = hydrate ? CommandKind::hydrate : CommandKind::write;
            c.crcs = std::move(part.crcs);
            c.payload = std::move(part.data);
        } else {
            c.kind = CommandKind::zero;  // the store punches whole fs blocks
        }
        _node.submit_command(encode_command(c), _options.attempt_timeout)
            .thenValue([post = _post, self = this->weak_from_this(), done, term](auto&&) {
                post([self, done, term] {
                    if (auto s = self.lock()) {
                        s->give(done, PartResult{proto::HoldV2Status::ok, term, {}, {}});
                    }
                });
            })
            .thenError([post = _post, self = this->weak_from_this(), done,
                        term](const std::exception_ptr&) {
                // Proposed, outcome unknown: it may still commit.
                post([self, done, term] {
                    if (self.lock()) {
                        done(PartResult{proto::HoldV2Status::io_suspended, term, {}, {}});
                    }
                });
            })
            .detach();
    }

    auto tick() -> void override {
        check_store();
        check_cut_hold();
        // Waiting reads first: an apply may have released them.
        auto waiting = std::move(_waiting);
        _waiting.clear();
        for (auto& w : waiting) {
            finish_read(std::move(w));
        }
        check_fail_slow();
        if (_node.is_leader() && !_group->is_witness() && !_store_failed) {
            lead();
            drive_membership();
        }
    }

    // ── snapshot cuts (task 27d) ────────────────────────────────────────────
    //
    // prepare_cut: this leader stops giving `ok` answers (it still
    // proposes, commits and applies), proposes the `cut` marker, and
    // answers `ok` with the marker's index once it has committed and
    // applied. The hold lasts until commit_cut or abort_cut, or until
    // `timeout`, when the leader releases by itself and gives the cut up
    // (a `cut_done(failed)`, and commit_cut answers `failed` from then
    // on): a commit arriving after answers went out could no longer
    // promise that nothing acknowledged after a marker depends on
    // something before another group's. Losing leadership turns the held
    // answers into `io_suspended` (the initiator resends; those writes
    // are committed or not, never acknowledged early) and ends the hold;
    // commit_cut then answers `not_leader`, and the controller aborts.
    // A prepare for the cut being prepared waits with it; for a cut this
    // group already has or gave up, `failed`.
    auto prepare_cut(std::uint64_t cut_id, CutCommandKind kind, std::chrono::milliseconds timeout,
                     CutDone done) -> void {
        const auto term = _node.get_current_term();
        if (!_node.is_leader() || _group->is_witness() || _store_failed || _group->failed()) {
            done({CutStatus::not_leader, term, 0});
            return;
        }
        if (_hold) {
            if (_hold->cut_id != cut_id || _hold->term != term) {
                done({CutStatus::busy, term, 0});
            } else if (_hold->marked) {
                done({CutStatus::ok, term, _hold->index});
            } else {
                _hold->waiting.push_back(std::move(done));
            }
            return;
        }
        if (cut_id == 0 || _given_up.contains(cut_id) || _committed.contains(cut_id) ||
            _group->open_cuts().contains(cut_id)) {
            done({CutStatus::failed, term, 0});
            return;
        }
        _hold = CutHold{};
        _hold->cut_id = cut_id;
        _hold->term = term;
        _hold->deadline = clock::now() + timeout;
        _hold->waiting.push_back(std::move(done));
        _node
            .submit_command(encode_command(cut_command({cut_id, kind})),
                            std::min(timeout, _options.attempt_timeout))
            .thenValue([post = _post, self = this->weak_from_this(), cut_id, term](auto&&) {
                post([self, cut_id, term] {
                    if (auto s = self.lock()) {
                        s->on_marker(cut_id, term, true);
                    }
                });
            })
            .thenError([post = _post, self = this->weak_from_this(), cut_id,
                        term](const std::exception_ptr&) {
                post([self, cut_id, term] {
                    if (auto s = self.lock()) {
                        s->on_marker(cut_id, term, false);
                    }
                });
            })
            .detach();
    }

    // Releases the held answers of a prepared cut: `ok` only if this
    // leader still holds it in the prepare's term.
    auto commit_cut(std::uint64_t cut_id) -> CutAnswer {
        const auto term = _node.get_current_term();
        if (!_node.is_leader() || _group->is_witness()) {
            return {CutStatus::not_leader, term, 0};
        }
        if (_committed.contains(cut_id)) {
            return {CutStatus::ok, term, 0};  // sent again
        }
        if (!_hold || _hold->cut_id != cut_id) {
            return {CutStatus::failed, term, 0};
        }
        if (!_hold->marked || !still_leading(_hold->term)) {
            return {CutStatus::failed, term, 0};
        }
        _committed.insert(cut_id);
        release(false);
        return {CutStatus::ok, term, 0};
    }

    // Gives a cut up: releases a hold on it and, on the leader, ends it
    // with `cut_done(failed)` if its marker is in the log.
    auto abort_cut(std::uint64_t cut_id) -> CutAnswer {
        const auto term = _node.get_current_term();
        if (_hold && _hold->cut_id == cut_id) {
            for (auto& w : std::exchange(_hold->waiting, {})) {
                w({CutStatus::failed, term, 0});
            }
            release(false);
        }
        _committed.erase(cut_id);
        give_up(cut_id);
        if (!_node.is_leader() || _group->is_witness()) {
            return {CutStatus::not_leader, term, 0};
        }
        return {CutStatus::ok, term, 0};
    }

    // Ends an uploaded cut (task 27e): on the leader, proposes
    // `cut_done(ok, part)`, which makes the part the group's base, and
    // answers `ok` once it commits. `not_leader` off the leader (or when
    // the proposal fails there), `failed` for a cut the group no longer
    // has open, was given up here, or is already being ended.
    auto complete_cut(std::uint64_t cut_id, const std::array<std::byte, 32>& part, CutDone done)
        -> void {
        const auto term = _node.get_current_term();
        if (!_node.is_leader() || _group->is_witness()) {
            done({CutStatus::not_leader, term, 0});
            return;
        }
        if (_given_up.contains(cut_id) || _ending.contains(cut_id) ||
            !_group->open_cuts().contains(cut_id) ||
            std::ranges::all_of(part, [](std::byte b) { return b == std::byte{0}; })) {
            done({CutStatus::failed, term, 0});
            return;
        }
        _ending.insert(cut_id);
        auto shared = std::make_shared<CutDone>(std::move(done));
        _node
            .submit_command(encode_command(cut_done_command({cut_id, CutOutcome::ok, part})),
                            _options.attempt_timeout)
            .thenValue([post = _post, self = this->weak_from_this(), cut_id, term, shared](auto&&) {
                post([self, cut_id, term, shared] {
                    if (auto s = self.lock()) {
                        s->_ending.erase(cut_id);
                    }
                    (*shared)({CutStatus::ok, term, 0});
                });
            })
            .thenError([post = _post, self = this->weak_from_this(), cut_id, term,
                        shared](const std::exception_ptr&) {
                post([self, cut_id, term, shared] {
                    auto status = CutStatus::not_leader;
                    if (auto s = self.lock()) {
                        s->_ending.erase(cut_id);
                        if (s->_node.is_leader()) {
                            status = CutStatus::failed;
                        }
                    }
                    (*shared)({status, term, 0});
                });
            })
            .detach();
    }

    // Whether this leader holds answers for a cut now.
    [[nodiscard]] auto holding_cut() const -> std::optional<std::uint64_t> {
        return _hold ? std::optional{_hold->cut_id} : std::nullopt;
    }

    // The members fail-slow detection holds lagging now (on a leader).
    [[nodiscard]] auto held_slow() const -> std::vector<std::uint64_t> {
        return {_held.begin(), _held.end()};
    }

    // The block store failed (Requirement 9.3), seen once.
    [[nodiscard]] auto store_failed() const -> bool { return _store_failed; }

private:
    using node_id = std::remove_cvref_t<decltype(std::declval<const Node&>().get_node_id())>;

    // Raft names members by the host's node id type; the layout and khold's
    // bookkeeping by the u64 server id (kythira/khold/node_id.hpp).
    [[nodiscard]] static auto to_node(std::uint64_t server) -> node_id {
        return khold::to_node_id<node_id>(server);
    }
    [[nodiscard]] auto self_id() const -> std::uint64_t {
        return khold::to_server_id(_node.get_node_id());
    }

    struct Read {
        proto::HoldV2Header header;
        std::uint64_t column_lba{0};
        std::uint64_t term{0};
        clock::time_point deadline{};
        PartDone done;
    };

    auto start_read(const proto::HoldV2Header& h, std::uint64_t col, std::uint64_t term,
                    PartDone done) -> void {
        Read r{h, col, term, clock::now() + _options.attempt_timeout, std::move(done)};
        auto shared = std::make_shared<Read>(std::move(r));
        _node.read_barrier(_options.attempt_timeout)
            .thenValue([post = _post, self = this->weak_from_this(), shared](auto&&) {
                post([self, shared] {
                    if (auto s = self.lock()) {
                        s->finish_read(std::move(*shared));
                    }
                });
            })
            .thenError(
                [post = _post, self = this->weak_from_this(), shared](const std::exception_ptr&) {
                    post([self, shared] {
                        if (self.lock()) {
                            shared->done(
                                PartResult{proto::HoldV2Status::not_leader, shared->term, {}, {}});
                        }
                    });
                })
            .detach();
    }

    [[nodiscard]] auto zero_crc() -> std::uint32_t {
        if (!_zero_crc) {
            const std::vector<std::byte> zeros(_group->block_size(), std::byte{0});
            _zero_crc = ak::crc32c::of(zeros);
        }
        return *_zero_crc;
    }

    [[nodiscard]] auto still_leading(std::uint64_t term) const -> bool {
        return _node.is_leader() && _node.get_current_term() == term;
    }

    // Leadership confirmed at `r.term`: wait out overlapping uncommitted
    // writes, read, and answer only if this node still leads in that term.
    auto finish_read(Read r) -> void {
        const auto answer = [&](proto::HoldV2Status s) { r.done(PartResult{s, r.term, {}, {}}); };
        if (!still_leading(r.term)) {
            answer(proto::HoldV2Status::not_leader);
            return;
        }
        const auto& h = r.header;
        const auto gate = _group->read_gate(r.column_lba, h.blocks);
        if (gate.status != proto::HoldV2Status::ok) {
            answer(gate.status);
            return;
        }
        if (gate.wait_for_index != 0 && _group->apply_mark() < gate.wait_for_index) {
            if (clock::now() > r.deadline) {
                answer(proto::HoldV2Status::io_suspended);
                return;
            }
            _waiting.push_back(std::move(r));
            return;
        }
        PartResult out{proto::HoldV2Status::ok, r.term, {}, {}};
        out.data.resize(std::size_t{h.blocks} * _group->block_size());
        out.crcs.resize(h.blocks);
        auto bad = _group->read(r.column_lba, out.data, out.crcs);
        if (!bad) {
            answer(proto::HoldV2Status::not_leader);  // the store failed
            return;
        }
        if (!bad->empty()) {
            // Requirement 8.4: blocks no replica could mend fail this read
            // only. Others (9.4): suspect from now on; the next reconcile
            // copies them from a peer and the initiator's retry is served.
            const auto lost = _group->lost(*bad);
            std::erase_if(
                *bad, [&](std::uint64_t b) { return std::ranges::find(lost, b) != lost.end(); });
            if (bad->empty()) {
                answer(proto::HoldV2Status::io_error);
                return;
            }
            answer(_group->mark_unreadable(*bad) ? proto::HoldV2Status::repairing
                                                 : proto::HoldV2Status::not_leader);
            return;
        }
        // The store gives a never-written block CRC 0; the wire carries the
        // CRC32C of its zeros.
        const auto bs = _group->block_size();
        for (std::size_t i = 0; i < out.crcs.size(); ++i) {
            if (out.crcs[i] == 0) {
                const auto block = std::span{out.data}.subspan(i * bs, bs);
                if (std::ranges::all_of(block, [](std::byte b) { return b == std::byte{0}; })) {
                    out.crcs[i] = zero_crc();
                }
            }
        }
        if (!still_leading(r.term)) {
            answer(proto::HoldV2Status::not_leader);
            return;
        }
        give(r.done, std::move(out));
    }

    // A part's answer: held while a cut holds `ok` answers.
    auto give(const PartDone& done, PartResult r) -> void {
        if (_hold && r.status == proto::HoldV2Status::ok) {
            _hold->held.emplace_back(done, std::move(r));
            return;
        }
        done(std::move(r));
    }

    // Ends the hold, giving every held answer (as io_suspended when
    // `suspend`: the leader lost the term they were given in).
    auto release(bool suspend) -> void {
        if (!_hold) {
            return;
        }
        auto hold = std::move(*_hold);
        _hold.reset();
        for (auto& w : hold.waiting) {
            w({suspend ? CutStatus::not_leader : CutStatus::failed, _node.get_current_term(), 0});
        }
        for (auto& [done, r] : hold.held) {
            if (suspend) {
                r = PartResult{proto::HoldV2Status::io_suspended, r.term, {}, {}};
            }
            done(std::move(r));
        }
    }

    // The marker's proposal settled.
    auto on_marker(std::uint64_t cut_id, std::uint64_t term, bool committed) -> void {
        if (!_hold || _hold->cut_id != cut_id || _hold->term != term) {
            // Released meanwhile (timeout, abort, a lost term): the marker
            // that committed anyway is ended.
            if (committed) {
                give_up(cut_id);
            }
            return;
        }
        const auto open = _group->open_cuts();
        const auto it = open.find(cut_id);
        if (!committed || it == open.end() || !still_leading(term)) {
            release(!still_leading(term));
            give_up(cut_id);
            return;
        }
        _hold->marked = true;
        _hold->index = it->second.index;
        for (auto& w : std::exchange(_hold->waiting, {})) {
            w({CutStatus::ok, term, _hold->index});
        }
    }

    // Timeouts and lost terms (each tick).
    auto check_cut_hold() -> void {
        // Bookkeeping for cuts the group has ended goes with them.
        const auto open = _group->open_cuts();
        std::erase_if(_committed, [&](std::uint64_t id) { return !open.contains(id); });
        std::erase_if(_given_up, [&](std::uint64_t id) {
            return !open.contains(id) && !(_hold && _hold->cut_id == id) && !_ending.contains(id);
        });
        if (!_hold) {
            return;
        }
        if (!still_leading(_hold->term)) {
            release(true);
            return;
        }
        if (clock::now() >= _hold->deadline) {
            const auto id = _hold->cut_id;
            release(false);
            give_up(id);
        }
    }

    // Refuses later commits of `cut_id` and, on the leader, proposes its
    // `cut_done(failed)` once its marker is in the group.
    auto give_up(std::uint64_t cut_id) -> void {
        _given_up.insert(cut_id);
        if (!_node.is_leader() || _group->is_witness() || !_group->open_cuts().contains(cut_id) ||
            _ending.contains(cut_id)) {
            return;
        }
        _ending.insert(cut_id);
        _node
            .submit_command(encode_command(cut_done_command({cut_id, CutOutcome::failed, {}})),
                            _options.attempt_timeout)
            .thenValue([post = _post, self = this->weak_from_this(), cut_id](auto&&) {
                post([self, cut_id] {
                    if (auto s = self.lock()) {
                        s->_ending.erase(cut_id);
                    }
                });
            })
            .thenError(
                [post = _post, self = this->weak_from_this(), cut_id](const std::exception_ptr&) {
                    post([self, cut_id] {
                        if (auto s = self.lock()) {
                            s->_ending.erase(cut_id);  // the controller's abort retries
                        }
                    });
                })
            .detach();
    }

    auto report(proto::GroupFaultKind kind, std::uint64_t suspect) -> void {
        if (!_options.report) {
            return;
        }
        proto::GroupFault f;
        const auto l = _group->layout();
        f.volume_id = l ? l->volume_id : 0;
        f.group_id = _group->group_id();
        f.epoch = l ? l->epoch : 0;
        f.term = _node.get_current_term();
        f.suspect = suspect;
        f.kind = kind;
        _options.report(f);
    }

    // The other data members of this group in its applied layout that are
    // voters now (a learner still being rebuilt cannot take leadership).
    [[nodiscard]] auto data_peers() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        const auto g = layout_group();
        if (!g) {
            return out;
        }
        const auto cfg = _node.current_configuration();
        const auto voters = to_server_ids(cfg.nodes());
        const auto witnesses = to_server_ids(cfg.witnesses());
        const auto self = self_id();
        for (const auto& m : g->members) {
            if (m.kind == proto::MemberKind::data && m.server_id != self &&
                std::ranges::find(voters, m.server_id) != voters.end() &&
                std::ranges::find(witnesses, m.server_id) == witnesses.end()) {
                out.push_back(m.server_id);
            }
        }
        return out;
    }

    [[nodiscard]] auto layout_group() const -> std::optional<proto::StripeGroup> {
        const auto l = _group->layout();
        if (!l) {
            return std::nullopt;
        }
        const auto g =
            std::ranges::find(l->groups, _group->group_id(), &proto::StripeGroup::group_id);
        if (g == l->groups.end()) {
            return std::nullopt;
        }
        return *g;
    }

    // On the leader: one step at a time toward the applied layout's
    // membership (Requirement 10.1, design "Membership"): the controller
    // decides who is in the group, this only carries it out. A data
    // learner is promoted once it holds the leader's log and has reported
    // a clean column (the leader rebuilt what it reported suspect); a
    // leader the layout moves away hands leadership to a data voter that
    // stays before its own removal, so a move never waits for an election.
    auto drive_membership() -> void {
        if (_membership_busy || clock::now() < _next_membership) {
            return;
        }
        const auto g = layout_group();
        if (!g) {
            return;
        }
        const auto cfg = _node.current_configuration();
        const GroupMembership current{.voters = to_server_ids(cfg.nodes()),
                                      .witnesses = to_server_ids(cfg.witnesses()),
                                      .learners = to_server_ids(cfg.learners()),
                                      .joint = cfg.is_joint_consensus()};
        const auto step = next_membership_step(*g, current);
        if (!step) {
            return;
        }
        using A = MembershipAction;
        const auto self = self_id();
        const auto member = to_node(step->member);
        auto wait = [&] { _next_membership = clock::now() + _options.membership_retry; };
        switch (step->action) {
            case A::add_learner:
                _member_clean.erase(step->member);
                issue(_node.add_learner(member));
                return;
            case A::promote_to_voter:
            case A::promote_to_witness: {
                const auto match = _node.match_index_of(member);
                const auto caught_up = match && *match >= _group->apply_mark();
                const auto clean = _member_clean.find(step->member);
                const bool rebuilt = step->action == A::promote_to_witness ||
                                     (clean != _member_clean.end() && clean->second &&
                                      !_reconciling && !_group->reconcile_queued());
                if (!caught_up || !rebuilt) {
                    wait();
                    return;
                }
                issue(step->action == A::promote_to_voter ? _node.promote_to_voter(member)
                                                          : _node.promote_to_witness(member));
                return;
            }
            case A::remove_voter: {
                if (step->member != self) {
                    issue(_node.remove_server(member));
                    return;
                }
                const auto peers = data_peers();
                if (peers.empty()) {
                    wait();
                    return;
                }
                issue(_node.transfer_leadership(to_node(peers.front()), _options.handover_timeout));
                return;
            }
            case A::remove_learner:
                issue(_node.remove_learner(member));
                return;
        }
    }

    template<typename Future> auto issue(Future f) -> void {
        _membership_busy = true;
        std::move(f)
            .thenValue([post = _post, self = this->weak_from_this()](auto&&) {
                post([self] {
                    if (auto s = self.lock()) {
                        s->_membership_busy = false;
                    }
                });
            })
            .thenError([post = _post, self = this->weak_from_this()](const std::exception_ptr&) {
                post([self] {
                    if (auto s = self.lock()) {
                        s->_membership_busy = false;
                        s->_next_membership = clock::now() + s->_options.membership_retry;
                    }
                });
            })
            .detach();
    }

    auto check_store() -> void {
        if (_store_failed) {
            if (!_suppressed && clock::now() >= _suppress_at) {
                suppress();  // the hand-over did not finish in time
            }
            return;
        }
        if (!_group->failed()) {
            return;
        }
        _store_failed = true;
        report(proto::GroupFaultKind::media_error, self_id());
        const auto peers = data_peers();
        if (!_node.is_leader() || peers.empty()) {
            suppress();
            return;
        }
        // Hand over first: TimeoutNow lets the target campaign at once,
        // where a plain step-down waits out the followers' election timers.
        _suppress_at = clock::now() + _options.handover_timeout;
        _node.transfer_leadership(to_node(peers.front()), _options.handover_timeout)
            .thenValue([post = _post, self = this->weak_from_this()](auto&&) {
                post([self] {
                    if (auto s = self.lock()) {
                        s->suppress();
                    }
                });
            })
            .thenError([post = _post, self = this->weak_from_this()](const std::exception_ptr&) {
                post([self] {
                    if (auto s = self.lock()) {
                        s->suppress();
                    }
                });
            })
            .detach();
    }

    // Requirement 9.5, on the leader: act on the fail-slow verdicts. The
    // evidence is this leader's own, so a new term starts it over and
    // releases what the last one held.
    auto check_fail_slow() -> void {
        if (!_slow) {
            return;
        }
        const auto term = _node.get_current_term();
        const bool leading = _node.is_leader() && !_group->is_witness() && !_store_failed;
        if (!leading || term != _slow_term) {
            for (const auto id : _held) {
                _node.hold_lagging(to_node(id), false);
            }
            _held.clear();
            _slow_reported.clear();
            _slow->clear();
            _slow_term = term;
            if (!leading) {
                return;
            }
        }
        const auto verdict = _slow->slow(clock::now());
        const auto slow = [&](std::uint64_t id) {
            return std::ranges::find(verdict, id) != verdict.end();
        };
        for (auto it = _held.begin(); it != _held.end();) {
            if (slow(*it)) {
                ++it;
            } else {
                _node.hold_lagging(to_node(*it), false);  // the usual catch-up marks it in sync
                _slow_reported.erase(*it);
                it = _held.erase(it);
            }
        }
        const auto self = self_id();
        const auto peers = data_peers();
        for (const auto id : verdict) {
            if (!_slow_reported.insert(id).second) {
                continue;  // acted on already
            }
            report(proto::GroupFaultKind::fail_slow, id);
            if (id == self) {
                // The other data member leads from here; this one, still
                // slow, is then held lagging by it.
                if (!peers.empty()) {
                    _node.transfer_leadership(to_node(peers.front()), _options.handover_timeout)
                        .thenValue([](auto&&) {})
                        .thenError([](const std::exception_ptr&) {})
                        .detach();
                }
            } else if (std::ranges::find(peers, id) != peers.end()) {
                _node.hold_lagging(to_node(id), true);
                _held.insert(id);
            }
            // A slow witness is only reported: it holds no data to lag.
        }
    }

    auto suppress() -> void {
        if (_suppressed) {
            return;
        }
        _suppressed = true;
        _node.set_campaign_suppressed(true);
    }

    // After an election, and whenever a member reports suspect ranges: the
    // leader reconciles them, copying its own suspect blocks from an
    // up-to-date data member. Until every block is settled, reads there
    // answer `repairing`.
    auto lead() -> void {
        const auto term = _node.get_current_term();
        const auto now = clock::now();
        if (_reconciling || now < _next_reconcile) {
            return;
        }
        const bool reported = std::exchange(_member_reported, false);
        if (_reconciled_term == term && !reported && _group->suspect().empty() &&
            !_group->reconcile_queued()) {
            return;
        }
        const auto bs = std::max<std::uint64_t>(_group->block_size(), 1);
        auto plan =
            _group->begin_reconcile(GroupCommand::max_blocks,
                                    std::max<std::uint64_t>(_options.rebuild_chunk_bytes / bs, 1));
        if (!plan) {
            return;  // a failed store: check_store hands leadership over
        }
        const auto pace = std::chrono::duration_cast<clock::duration>(std::chrono::duration<double>(
            static_cast<double>(plan->payload_blocks * bs) /
            static_cast<double>(std::max<std::uint64_t>(_options.rebuild_rate, 1))));
        // A round that leaves reported ranges queued goes on at the paced
        // rate; one that may leave blocks waiting for a peer retries later.
        _next_reconcile =
            now + (plan->more ? pace : std::max<clock::duration>(pace, _options.reconcile_retry));
        _reconciling = true;
        auto round = std::make_shared<Round>();
        round->term = term;
        round->outstanding = 1;  // this call; each submit and fetch adds one
        for (const auto& cmd : plan->commands) {
            submit_reconcile(round, cmd);
        }
        for (const auto& r : plan->needs_peer) {
            for (auto at = r.lba; at < r.end(); ++at) {
                // A block suspect only because a read failed settles from
                // this leader's own copy once it reads clean, which matters
                // when the peer's copy is suspect too.
                if (auto c = _group->reread({at, 1})) {
                    submit_reconcile(round, *c);
                    continue;
                }
                if (!_peer_copy) {
                    round->complete = false;
                    continue;
                }
                ++round->outstanding;
                _peer_copy({at, 1}, [post = _post, self = this->weak_from_this(), round,
                                     at](PeerCopyResult c) {
                    post([self, round, at, c = std::move(c)] {
                        auto s = self.lock();
                        if (!s) {
                            return;
                        }
                        if (!s->still_leading(round->term)) {
                            round->complete = false;
                        } else if (c.command) {
                            s->_corrupt_since.erase(at);
                            s->submit_reconcile(round, *c.command);
                        } else if ((c.corrupt || c.suspect) && s->unrepairable(at)) {
                            // No copy reads clean, or none can be vouched
                            // for (this one needs a peer, the peers' are
                            // suspect or bad): the block is lost.
                            s->submit_reconcile(round, StripeGroup::lost_command({at, 1}));
                        } else {
                            if (!c.corrupt && !c.suspect) {
                                s->_corrupt_since.erase(at);
                            }
                            round->complete = false;
                        }
                        s->settle(round);
                    });
                });
            }
        }
        settle(round);
    }

    // No copy of block `at` reads clean, or none can be vouched for: true
    // once that has lasted `unrepairable_after`, reporting
    // checksum_unrepairable then.
    auto unrepairable(std::uint64_t at) -> bool {
        const auto now = clock::now();
        const auto [it, fresh] = _corrupt_since.try_emplace(at, now);
        if (fresh || now - it->second < _options.unrepairable_after) {
            return false;
        }
        _corrupt_since.erase(it);
        report(proto::GroupFaultKind::checksum_unrepairable, self_id());
        return true;
    }

    struct Round {
        std::uint64_t term{0};
        std::size_t outstanding{0};
        bool complete{true};
    };

    auto submit_reconcile(const std::shared_ptr<Round>& round, const GroupCommand& cmd) -> void {
        ++round->outstanding;
        _node.submit_command(encode_command(cmd), _options.attempt_timeout)
            .thenValue([post = _post, self = this->weak_from_this(), round](auto&&) {
                post([self, round] {
                    if (auto s = self.lock()) {
                        s->settle(round);
                    }
                });
            })
            .thenError(
                [post = _post, self = this->weak_from_this(), round](const std::exception_ptr&) {
                    post([self, round] {
                        if (auto s = self.lock()) {
                            round->complete = false;
                            s->settle(round);
                        }
                    });
                })
            .detach();
    }

    // Each submitted command, each peer fetch and lead() itself settle once.
    auto settle(const std::shared_ptr<Round>& round) -> void {
        if (--round->outstanding != 0) {
            return;
        }
        _reconciling = false;
        const bool leading = still_leading(round->term);
        if (round->complete && leading) {
            if (!_group->reconcile_queued()) {
                _group->end_reconcile();
                _reconciled_term = round->term;
            }
            // Otherwise reported ranges wait: the next round takes them.
        } else if (!leading) {
            _group->end_reconcile();  // the next term starts over
        } else {
            // Blocks still wait for a peer, or a command did not commit:
            // they stay under reconcile (reads answer `repairing`) and a
            // later turn retries. That turn must not take an earlier round
            // of this term for the last word: once the suspect ranges
            // clear, the ranges this round gated would otherwise answer
            // `repairing` with nothing left to take them back.
            _reconciled_term = 0;
        }
    }

    Node& _node;
    std::shared_ptr<StripeGroup> _group;
    Post _post;
    PeerCopy _peer_copy;
    RaftLocalGroupOptions _options;
    std::vector<Read> _waiting;
    std::optional<std::uint32_t> _zero_crc;
    bool _reconciling{false};
    bool _member_reported{false};
    bool _store_failed{false};
    bool _suppressed{false};
    clock::time_point _suppress_at{};
    std::shared_ptr<FailSlowDetector> _slow;
    std::uint64_t _slow_term{0};
    std::set<std::uint64_t> _held;           // followers held lagging as slow
    std::set<std::uint64_t> _slow_reported;  // verdicts acted on this term
    std::uint64_t _reconciled_term{0};
    clock::time_point _next_reconcile{};
    // Membership driver: one step in flight; members' latest reports.
    bool _membership_busy{false};
    clock::time_point _next_membership{};
    std::map<std::uint64_t, bool> _member_clean;
    std::map<std::uint64_t, clock::time_point> _corrupt_since;  // blocks no copy of reads clean
    // Snapshot cuts: the hold of the cut being prepared, cuts committed
    // or given up here (while the group has them open), and cut_done
    // proposals in flight.
    struct CutHold {
        std::uint64_t cut_id{0};
        std::uint64_t term{0};
        clock::time_point deadline{};
        bool marked{false};
        std::uint64_t index{0};
        std::vector<CutDone> waiting;
        std::vector<std::pair<PartDone, PartResult>> held;
    };
    std::optional<CutHold> _hold;
    std::set<std::uint64_t> _committed;
    std::set<std::uint64_t> _given_up;
    std::set<std::uint64_t> _ending;
};

}  // namespace kythira::khold
