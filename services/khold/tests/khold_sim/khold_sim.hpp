// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold_sim (.kiro/specs/khold-block-service/ task 8, Requirements 20.1 and
// 20.2): one stripe group (two data replicas and a witness) under real
// Raft nodes over the network simulator, driven by a reference initiator
// that speaks hold wire version 2 through antikythera's codecs, with
// seeded faults, and checked for per-block linearizability, no lost
// acknowledged write, no two leaders holding read leases at once, and
// convergence of the data replicas once the run quiesces.
//
// Time is real, not simulated: the Raft core reads std::chrono::steady_clock
// and its futures time out on the backend's timers, so a seed fixes the
// workload and the fault schedule but not every interleaving, and clock
// drift cannot be injected. A failing seed reproduces often, not always.
//
// Each member runs the real gateway function (gateway.hpp) over a
// RaftLocalGroup (local_group.hpp): guests open sessions with HELLO, follow
// REDIRECTs, and the leader reconciles after elections through the same
// code khold_node runs. What task 13's node will carry over the wire, the
// world does directly: members' suspect ranges reach the leader by
// reading their objects, and a leader's peer copies read the other data
// replica once its log matches the leader's. The world also plays the
// controller and the guests' helm: layout changes (moves, a QoS change,
// the fence after a compute server dies, a new attachment) reach the
// members through the leader at once and the guests after
// `Params::helm_delay`.

#include "../khold_raft_group.hpp"
#include "../khold_test_layout.hpp"

#include <kythira/khold/forward_group.hpp>
#include <kythira/khold/gateway.hpp>
#include <kythira/khold/khold_proto.hpp>
#include <kythira/khold/local_group.hpp>
#include <kythira/khold/scrub.hpp>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace khold_sim {

namespace kh = kythira::khold;
namespace proto = ak::proto;
namespace krg = khold_raft_group;
using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
using Bytes = std::vector<std::byte>;

inline constexpr std::uint32_t bs = krg::block_size;
inline constexpr std::uint32_t stripe_unit = 64U << 10U;  // 16 blocks
inline constexpr std::uint64_t unit_blocks = stripe_unit / bs;
inline constexpr std::uint64_t layout_epoch = 1;
// The checker's memo is a 64-bit mask per block. Guests leave a block
// alone once it has `workload_ops_per_block` operations, keeping room for
// the final read, so a fast machine runs more blocks, not longer ones.
inline constexpr std::size_t max_ops_per_block = 64;
inline constexpr std::size_t workload_ops_per_block = max_ops_per_block - 4;

// The Raft timings of every member: leases on, as khold groups run.
inline auto sim_config(kythira::raft_configuration& cfg) -> void {
    cfg._election_timeout_min = 150ms;
    cfg._election_timeout_max = 300ms;
    cfg._heartbeat_interval = 25ms;
    cfg._rpc_timeout = 100ms;
    cfg._read_lease = true;
    cfg._clock_drift_bound = 25ms;
    cfg._member_deadline = 200ms;
    // Pipelined replication, as khold_node runs it (task 24).
    cfg._max_appends_in_flight = 2;
    // A snapshot here is a few hundred bytes of group state (the payloads
    // stay in the store), so a reply lost to a cut must not hold the
    // transfer, and with it every later one to that follower, for the
    // 30 s default deadline and its retries.
    cfg._install_snapshot_timeout = 300ms;
    cfg._install_snapshot_retry_policy = {.initial_delay = 50ms,
                                          .max_delay = 400ms,
                                          .backoff_multiplier = 2.0,
                                          .jitter_factor = 0.1,
                                          .max_attempts = 3};
}

// ── workload stamps ────────────────────────────────────────────────────────

// Every block a write carries begins with (op id, lba, magic) and the rest
// is derived from them, so a read names the one write it returns and any
// torn or foreign block shows.
inline constexpr std::uint64_t stamp_magic = 0x6B686F6C645F7331ULL;  // "khold_s1"

inline auto stamp(std::span<std::byte> block, std::uint64_t op, std::uint64_t lba) -> void {
    std::array<std::uint64_t, 3> head{op, lba, stamp_magic};
    std::memcpy(block.data(), head.data(), sizeof(head));
    for (std::size_t i = sizeof(head); i < block.size(); ++i) {
        block[i] = std::byte{static_cast<std::uint8_t>((op * 31U) + (lba * 7U) + i)};
    }
}

// The op whose stamp `block` holds (0: all zeros, never written), or
// nullopt for anything else.
inline auto writer_of(std::span<const std::byte> block, std::uint64_t lba)
    -> std::optional<std::uint64_t> {
    if (std::ranges::all_of(block, [](std::byte b) { return b == std::byte{0}; })) {
        return 0;
    }
    std::array<std::uint64_t, 3> head{};
    std::memcpy(head.data(), block.data(), sizeof(head));
    if (head[1] != lba || head[2] != stamp_magic || head[0] == 0) {
        return std::nullopt;
    }
    Bytes expect(block.size());
    stamp(expect, head[0], lba);
    if (!std::ranges::equal(expect, block)) {
        return std::nullopt;
    }
    return head[0];
}

inline auto crc_bytes(std::span<const std::byte> data) -> Bytes {
    const std::size_t n = data.size() / bs;
    Bytes out(n * proto::hold_block_crc_size);
    for (std::size_t i = 0; i < n; ++i) {
        const auto c = ak::crc32c::of(data.subspan(i * bs, bs));
        for (std::size_t b = 0; b < 4; ++b) {
            out[(i * 4) + b] = std::byte{static_cast<std::uint8_t>(c >> (8U * b))};
        }
    }
    return out;
}

inline auto crc_at(std::span<const std::byte> crcs, std::size_t i) -> std::uint32_t {
    std::uint32_t c = 0;
    for (std::size_t b = 0; b < 4; ++b) {
        c |= std::to_integer<std::uint32_t>(crcs[(i * 4) + b]) << (8U * b);
    }
    return c;
}

// ── history ────────────────────────────────────────────────────────────────

struct Op {
    std::uint64_t id{0};
    bool write{false};
    std::uint64_t lba{0};
    std::uint32_t blocks{0};
    clock_type::time_point invoked{};
    std::optional<clock_type::time_point> completed;  // nullopt: no answer
    // A write that failed after one of its attempts reached a leader's
    // log may still take effect: it is indeterminate, not failed.
    bool maybe_applied{false};
    bool ok{false};
    std::vector<std::optional<std::uint64_t>> got;  // reads: writer per block
};

// Per-block linearizability (Wing and Gong's search, memoised): every
// block is a register whose writes carry unique values. Completed writes
// and reads must all take effect inside their intervals in an order that
// explains every read; an indeterminate write may take effect any time
// after its invocation, or never. Returns a description of the first
// block that has no such order.
class LinearizabilityChecker {
public:
    // What a block holds before any write: zeros (writer 0), or for a
    // volume made from a source (task 28c) the source's own stamp.
    explicit LinearizabilityChecker(std::function<std::uint64_t(std::uint64_t lba)> initial =
                                        [](std::uint64_t) { return std::uint64_t{0}; })
        : _initial{std::move(initial)} {}

    auto add(const Op& op) -> void { _ops.push_back(op); }

    [[nodiscard]] auto check() const -> std::optional<std::string> {
        std::map<std::uint64_t, std::vector<Event>> per_block;
        for (const auto& op : _ops) {
            if (op.write && !op.ok && !op.maybe_applied) {
                continue;  // rejected before any log: never took effect
            }
            if (!op.write && !op.ok) {
                continue;  // a failed read returned nothing
            }
            for (std::uint32_t b = 0; b < op.blocks; ++b) {
                Event e;
                e.op = op.id;
                e.write = op.write;
                e.begin = op.invoked;
                e.end = op.ok && op.completed ? *op.completed : clock_type::time_point::max();
                e.required = op.ok;
                if (op.write) {
                    e.value = op.id;
                } else {
                    if (!op.got[b]) {
                        return "read " + std::to_string(op.id) + " block " +
                               std::to_string(op.lba + b) + " returned torn or foreign data";
                    }
                    e.value = *op.got[b];
                }
                per_block[op.lba + b].push_back(e);
            }
        }
        for (auto& [lba, events] : per_block) {
            if (events.size() > max_ops_per_block) {
                return "block " + std::to_string(lba) + " has more than " +
                       std::to_string(max_ops_per_block) + " operations";
            }
            if (!linearizable(events, _initial(lba))) {
                std::ostringstream why;
                why << "block " << lba << " is not linearizable:";
                const auto t0 = events.front().begin;
                for (const auto& e : events) {
                    why << "\n  " << (e.write ? "W" : "R") << " op " << e.op << " value " << e.value
                        << " ["
                        << std::chrono::duration_cast<std::chrono::milliseconds>(e.begin - t0)
                               .count()
                        << ", "
                        << (e.end == clock_type::time_point::max()
                                ? std::string{"inf"}
                                : std::to_string(
                                      std::chrono::duration_cast<std::chrono::milliseconds>(e.end -
                                                                                            t0)
                                          .count()))
                        << "] ms" << (e.required ? "" : " (indeterminate)");
                }
                return why.str();
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto size() const -> std::size_t { return _ops.size(); }

private:
    struct Event {
        std::uint64_t op{0};
        bool write{false};
        std::uint64_t value{0};
        clock_type::time_point begin{};
        clock_type::time_point end{};
        bool required{true};
    };

    static auto linearizable(std::vector<Event>& events, std::uint64_t initial) -> bool {
        std::ranges::sort(events, {}, &Event::begin);
        const auto n = events.size();
        std::uint64_t required = 0;
        for (std::size_t i = 0; i < n; ++i) {
            if (events[i].required) {
                required |= std::uint64_t{1} << i;
            }
        }
        std::unordered_set<std::pair<std::uint64_t, std::uint64_t>, PairHash> seen;
        return search(events, required, 0, initial, seen);
    }

    struct PairHash {
        auto operator()(const std::pair<std::uint64_t, std::uint64_t>& p) const noexcept
            -> std::size_t {
            return std::hash<std::uint64_t>{}(p.first * 0x9E3779B97F4A7C15ULL ^ p.second);
        }
    };

    // `done`: events already linearized; `value`: the register now.
    static auto search(const std::vector<Event>& ev, std::uint64_t required, std::uint64_t done,
                       std::uint64_t value,
                       std::unordered_set<std::pair<std::uint64_t, std::uint64_t>, PairHash>& seen)
        -> bool {
        if ((done & required) == required) {
            return true;
        }
        if (!seen.insert({done, value}).second) {
            return false;
        }
        // An event may go next only if it began before every other pending
        // required event ended.
        auto horizon = clock_type::time_point::max();
        for (std::size_t i = 0; i < ev.size(); ++i) {
            if ((done >> i & 1U) == 0 && ev[i].required) {
                horizon = std::min(horizon, ev[i].end);
            }
        }
        for (std::size_t i = 0; i < ev.size(); ++i) {
            if ((done >> i & 1U) != 0 || ev[i].begin > horizon) {
                continue;
            }
            const auto& e = ev[i];
            if (!e.write && e.value != value) {
                continue;
            }
            if (search(ev, required, done | (std::uint64_t{1} << i), e.write ? e.value : value,
                       seen)) {
                return true;
            }
        }
        return false;
    }

    std::function<std::uint64_t(std::uint64_t)> _initial;
    std::vector<Op> _ops;
};

// ── the world ──────────────────────────────────────────────────────────────

struct Fault {
    enum class Kind : std::uint8_t {
        crash,          // process restart; `power_loss` also drops unsynced data
        isolate,        // cut a node from both peers
        cut_one_way,    // drop a -> b only
        lossy,          // a <-> b drops some messages and adds latency
        heal,           // every link back, clean
        stop,           // the node stays down until heal_all()
        start,          // a stopped node starts again
        cut_initiator,  // the initiator can no longer reach a node
        eio_write,      // the node's data file refuses writes: its store fails
        eio_read,       // the node's data file refuses reads for a while (bad blocks)
        slow_disk,      // the node's syncs take `slow_disk_delay` until heal_all()
        replace,        // the controller moves `node`'s replica to the spare
        move_back,      // ... and the spare's replica back to the server it left
        layout_bump,    // a new layout epoch (a QoS change) that guests learn late
        compute_loss,   // the compute server dies: detach, fence, attach anew
        drive_full,     // `node`'s drive has no free space left (overcommit)
        bit_rot,        // a written block's bytes change under its CRC on `node`
        split,          // a layout naming the gateway node: guests move to it (task 15)
        colocate,       // a layout without it: guests move back to the leaders
        // The controller is down until heal: its actions (replace,
        // move_back, layout_bump, compute_loss, split, colocate) wait and
        // run once it is back (design "Failure cases", controller_outage).
        controller_down,
        // `node` is cut off from the controller only (its peers and the
        // guests still reach it) until heal: a layout reaches it only
        // through its group's log, so while it leads, new layouts wait
        // (controller_link_cut).
        controller_cut,
        // `node`'s Raft log device is full: every log and hard state write
        // fails (ENOSPC), which is a store failure of that replica
        // (design "Failure cases", log_full).
        log_full,
    };
    Kind kind{Kind::heal};
    std::uint64_t node{0};
    std::uint64_t other{0};
    bool power_loss{false};
    // bit_rot: the same block rots on every data replica (no good copy
    // left: Requirement 8.4's unrepairable case).
    bool everywhere{false};
};

struct Params {
    std::uint64_t seed{1};
    clock_type::duration workload{1500ms};
    std::size_t guests{4};
    std::uint64_t blocks{64};  // the volume: four stripe units
    double write_ratio{0.6};
    // Named impaired cases (two overlapping faults on the data replicas):
    // khold may record blocks lost that no copy can vouch for, so a read
    // there may fail with io_error.
    bool impaired{false};
    clock_type::duration op_deadline{2s};
    clock_type::duration attempt_timeout{400ms};
    // Random faults: one every `fault_every` on average; none when empty.
    std::optional<clock_type::duration> fault_every{250ms};
    // Each data member's payload window: small, so a follower that falls
    // behind catches up by region copy (restored entries and a reconcile).
    std::size_t window_limit{64 * 1024};
    // Log compaction within the run (Raft's snapshot threshold), so that a
    // follower that falls far enough behind installs a snapshot and is
    // rebuilt from the changed-region map. 0: Raft's default, which a run
    // never reaches. Random runs leave it off for now: under random faults
    // with compaction on, about one seed in a hundred still ends with both
    // data replicas suspect over a range (see tasks.md, task 10).
    std::size_t snapshot_threshold{0};
    // Each data member scrubs its column (task 12), a full pass in about
    // 125 ms at the sim's scale; off unless a case asks.
    bool scrub{false};
    // How long after a layout change the guests' helm delivers it: while
    // it has not, guests speak the older epoch and members answer
    // stale_epoch (sim `stale_layout`).
    clock_type::duration helm_delay{0};
    // Scheduled faults, by offset from the workload's start.
    std::vector<std::pair<clock_type::duration, Fault>> schedule;
    // A volume made from a snapshot (task 28c): every block starts as the
    // source's stamp (writer `source_writer`) except in `source_holes`
    // (column chunks of 16 blocks, all zeros); the leader fetches chunks
    // `source_delay` after asking, and walks at `source_mib_per_s`.
    bool sourced{false};
    std::set<std::uint64_t> source_holes{2};
    clock_type::duration source_delay{30ms};
    std::uint32_t source_mib_per_s{1};
    std::uint8_t source_flags{0};  // proto::source_flags
};

// The writer id the source's blocks carry (no op has it).
inline constexpr std::uint64_t source_writer = std::uint64_t{1} << 62U;
inline constexpr std::uint8_t source_chunk_shift = 16;  // 64 KiB: 16 blocks

struct Outcome {
    std::size_t ops{0};
    std::size_t acked_writes{0};
    std::size_t ok_reads{0};
    std::size_t faults{0};
    std::size_t elections{0};
    std::size_t media_errors{0};  // group_fault media_error reports
    std::size_t repairing{0};     // parts answered `repairing`
    // group_fault fail_slow reports: the slow member each named.
    std::vector<std::uint64_t> fail_slow;
    // Each new leader seen, in order (its node id).
    std::vector<std::uint64_t> leaders;
    // The node each injected fault hit, once 0 and `data_follower` resolved.
    std::vector<std::uint64_t> fault_nodes;
    // The data members at the end (a `replace` puts the spare in).
    std::vector<std::uint64_t> data;
    std::size_t stale_epochs{0};   // parts answered stale_epoch
    std::size_t no_space{0};       // writes refused with no_space
    std::size_t scrub_found{0};    // bad blocks scrubbing found
    std::size_t impaired_lost{0};  // blocks khold recorded lost (impaired cases)
    std::size_t io_errors{0};      // reads answered io_error (lost blocks)
    std::size_t unrepairable{0};   // checksum_unrepairable reports
    std::size_t via_gateway{0};    // ops a guest completed through the gateway node
    std::uint64_t forwarded{0};    // parts the gateway node forwarded
    // Ops completed while the controller was down or cut from a member,
    // and the controller actions that waited for it.
    std::size_t ops_without_controller{0};
    std::size_t deferred_actions{0};
    // Sourced runs: chunk fetches asked of the source, and the hydration
    // stats the leaders reported at the end (summed).
    std::size_t source_fetches{0};
    std::uint64_t hydrated_holes{0};
    std::uint64_t hydrated_fetched{0};
    // When (ms into the run) each layout epoch was first seen committed.
    std::vector<std::pair<std::uint64_t, std::int64_t>> layout_commits;
    // What members answered the dead compute server's late requests.
    std::vector<proto::HoldV2Status> late_answers;
};

// A fault's node: 0 is whoever leads (see World::inject), and
// `data_follower` the data member that does not.
inline constexpr std::uint64_t data_follower = 99;
// The gateway-only node of a split layout (task 15): no replica, no Raft,
// a Gateway whose group is a ForwardGroup.
inline constexpr std::uint64_t gateway_id = krg::max_members + 1;
// ... and `last_hit` the node the previous fault hit.
inline constexpr std::uint64_t last_hit = 98;
// How long an injected read error lasts before the drive "remaps" it.
inline constexpr auto read_error_life = 300ms;
// A slow disk: 10 ms per file synced (a store sync syncs two), far above
// the in-memory drive and the links but short of stalling heartbeats.
inline constexpr auto slow_disk_delay = 10ms;

// Fail-slow detection at the sim's scale: windows of a few hundred
// milliseconds where production uses a minute, and a floor well above
// the links' jitter.
inline auto sim_fail_slow() -> kh::FailSlowOptions {
    kh::FailSlowOptions o;
    o.slow_window = 300ms;
    o.sample_window = 1500ms;
    o.slow_floor = 15ms;
    o.min_samples = 5;
    return o;
}

class World {
public:
    explicit World(Params p)
        : _p(std::move(p)),
          _rng(_p.seed),
          _cluster([threshold = _p.snapshot_threshold](kythira::raft_configuration& cfg) {
              sim_config(cfg);
              if (threshold != 0) {
                  cfg._snapshot_threshold_bytes = threshold;
              }
          }) {
        _cluster.sim.set_multi_hop(false);
        _layout = khold_test::layout(layout_epoch, _p.blocks, bs, stripe_unit, 1);
        if (_p.sourced) {
            proto::LayoutSource src;
            src.kind = proto::LayoutSourceKind::snapshot;
            src.chunk_shift = source_chunk_shift;
            src.store_id = 1;
            src.hydrate_mib_per_s = _p.source_mib_per_s;
            src.flags = _p.source_flags;
            src.manifest_name[0] = std::byte{1};
            _layout.source = src;
            _layout.flags |= proto::layout_flags::sourced;
        }
        _live.fill(true);
        _live[krg::spare_id - 1] = false;
        _initiator_link.fill(true);
        for (const auto id : _present) {
            rebuild(id);
        }
    }

    // Close the inbox before the members go: their late callbacks drop.
    ~World() { _inbox->close(); }
    World(const World&) = delete;
    World(World&&) = delete;
    auto operator=(const World&) -> World& = delete;
    auto operator=(World&&) -> World& = delete;

    // Runs the workload and the faults, quiesces, and checks everything.
    // The newest snapshot member `id`'s node holds (0: none past the seed).
    [[nodiscard]] auto snapshot_index(std::uint64_t id) -> std::uint64_t {
        auto* n = node(id);
        return n == nullptr ? 0 : n->log_bounds().snapshot_index;
    }

    auto run() -> Outcome {
        BOOST_TEST_MESSAGE("khold_sim seed " << _p.seed);
        commit_layout();
        const auto t0 = clock_type::now();
        _t0 = t0;
        auto next_fault = _p.fault_every ? t0 + random_gap() : clock_type::time_point::max();
        std::size_t schedule_at = 0;
        _guests_state.resize(_p.guests);
        while (clock_type::now() - t0 < _p.workload) {
            step();
            const auto now = clock_type::now();
            while (schedule_at < _p.schedule.size() && now - t0 >= _p.schedule[schedule_at].first) {
                inject(_p.schedule[schedule_at++].second);
            }
            if (_p.fault_every && now >= next_fault) {
                auto f = random_fault();
                if (f.power_loss && !redundant()) {
                    // Power loss on the only good copy of a block can tear
                    // an uncommitted write over its committed content: a
                    // second fault, beyond what one group survives (the
                    // design's impaired case). Random runs keep to single
                    // faults; named cases may go further.
                    f.power_loss = false;
                }
                if (f.kind == Fault::Kind::eio_write && !redundant()) {
                    // Likewise a write failing on the second data replica
                    // while the first is down or rebuilding: the entry's
                    // payload is then on neither.
                    f.kind = Fault::Kind::heal;
                }
                if (cuts_off_a_data_member(f) && !redundant()) {
                    // Likewise a data member crashing or cut off while the
                    // other copy is still down, suspect or behind: if it
                    // led, its uncommitted writes landed in place over the
                    // only good copy, and the next leader truncates them,
                    // so neither copy holds the committed bytes there (as
                    // random seed 136 found) and khold records them lost
                    // (named case two_leaders_cut_off_in_turn). Random runs
                    // wait for the group to be whole again before the next
                    // such fault.
                    f.kind = Fault::Kind::heal;
                }
                inject(f);
                next_fault = now + random_gap();
            }
            for (std::size_t g = 0; g < _guests_state.size(); ++g) {
                if (!_guests_state[g].busy && _compute == Compute::attached) {
                    start_op(g);
                }
            }
        }
        // Let every guest finish its op, with the faults still standing.
        drain(_p.op_deadline + 500ms);
        heal_all();
        quiesce();
        final_reads();
        if (_p.sourced) {
            wait_hydrated();
        }
        check();
        check_one_layout();
        _out.data = _data;
        _out.forwarded = _forward_stats->forwarded;
        return _out;
    }

    // Requirement 15.5: however a layout migration was stopped or
    // reversed, the volume ends served by exactly one layout: the one
    // the controller published last, which the guests hold, every member
    // applied, and the gateway node serves exactly when it names it.
    auto check_one_layout() -> void {
        BOOST_REQUIRE_MESSAGE(
            _helm_epoch == _layout.epoch,
            "the guests hold epoch " << _helm_epoch << ", the controller " << _layout.epoch);
        for (const auto id : _data) {
            BOOST_REQUIRE_MESSAGE(
                group(id) != nullptr && group(id)->layout_epoch() == _layout.epoch,
                "member " << id << " did not apply the last layout");
        }
        const bool split = !_layout.gateways.empty();
        BOOST_REQUIRE_MESSAGE(static_cast<bool>(_gw_group) == split,
                              "the gateway node serves the volume: "
                                  << (_gw_group ? 1 : 0) << ", layout split: " << split);
        BOOST_REQUIRE(guests_split() == split);
    }

    [[nodiscard]] auto cluster() -> krg::cluster& { return _cluster; }

    // Sim cases outside the guests' workload (task 28c: zeros and hydrate
    // writes, which the guests never send): start() commits the layout,
    // then serve() hands one part to whoever leads and steps the world
    // until it answers.
    auto start() -> void { commit_layout(); }
    [[nodiscard]] auto hydration_fetches() const -> std::size_t { return _out.source_fetches; }
    auto serve(proto::HoldV2Opcode opcode, std::uint64_t lba, std::uint32_t blocks,
               std::uint16_t flags = 0, Bytes data = {}) -> kh::PartResult {
        krg::node_t* l = nullptr;
        BOOST_REQUIRE(krg::wait_until([&] {
            step();
            l = _cluster.leader();
            return l != nullptr && _members[l->get_node_id() - 1].local != nullptr;
        }));
        kh::Part part;
        part.header = header(opcode);
        part.header.lba = lba;
        part.header.blocks = blocks;
        part.header.flags = flags;
        part.header.group_id = khold_test::first_group_id;
        if (opcode == proto::HoldV2Opcode::write) {
            part.crcs = kh::block_crcs(data, bs);
            part.data = std::move(data);
        }
        auto answer = std::make_shared<std::optional<kh::PartResult>>();
        _members[l->get_node_id() - 1].local->serve(
            std::move(part), [answer](kh::PartResult r) { *answer = std::move(r); });
        BOOST_REQUIRE(krg::wait_until(
            [&] {
                step();
                return answer->has_value();
            },
            5s));
        return std::move(**answer);
    }
    // A fault now, as a schedule entry would inject it (node 0 aims at
    // the leader, data_follower at the other data member, last_hit at the
    // node the last fault hit), and steps until `done` holds.
    auto act(Fault f) -> void { inject(f); }
    [[nodiscard]] auto step_until(const std::function<bool()>& done,
                                  std::chrono::milliseconds limit = 10s) -> bool {
        return krg::wait_until(
            [&] {
                step();
                return done();
            },
            limit);
    }
    [[nodiscard]] auto group_of(std::uint64_t id) -> kh::StripeGroup* { return group(id); }
    [[nodiscard]] auto last_fault_node() const -> std::uint64_t {
        return _out.fault_nodes.empty() ? 0 : _out.fault_nodes.back();
    }
    // The source's blocks [lba, lba + blocks) of the volume.
    [[nodiscard]] static auto source_blocks(std::uint64_t lba, std::uint32_t blocks) -> Bytes {
        Bytes out(std::size_t{blocks} * bs);
        for (std::uint32_t b = 0; b < blocks; ++b) {
            stamp(std::span{out}.subspan(std::size_t{b} * bs, bs), source_writer, lba + b);
        }
        return out;
    }

private:
    // What runs on one member: its gateway function and its group, rebuilt
    // whenever the member's node is (each rebuild is a new incarnation,
    // and sessions to an older one are gone).
    struct Member {
        std::shared_ptr<kh::RaftLocalGroup<krg::node_t>> local;
        std::unique_ptr<kh::Gateway> gateway;
        std::uint64_t incarnation{0};
    };

    // A guest's session to one member.
    struct Session {
        enum class State : std::uint8_t {
            none,
            hello_sent,
            open
        };
        State state{State::none};
        std::uint64_t incarnation{0};
        kh::Gateway::SessionId id{0};
        clock_type::time_point hello_at{};
    };

    struct Attempt {
        std::uint64_t op{0};
        std::uint64_t node{0};
        Bytes request;
        clock_type::time_point sent{};
    };

    struct Guest {
        bool busy{false};
        std::uint64_t op{0};
        std::uint64_t target{1};
        std::optional<Attempt> attempt;
        clock_type::time_point retry_at{};
        Bytes data;  // the write's blocks, or the read's buffer
        std::array<Session, krg::max_members + 1> sessions{};  // the last: the gateway node
        std::optional<proto::HoldV2Status> last_status;        // for failure messages
    };

    // Deferred work from future callbacks, run on the driving thread. The
    // inbox outlives the World: a Raft future can complete after the seed
    // ends (its node threads are still stopping), and posting into a
    // closed inbox drops the work instead of touching a freed World.
    struct Inbox {
        std::mutex mu;
        std::deque<std::function<void()>> work;
        bool closed{false};

        auto post(std::function<void()> fn) -> void {
            const std::lock_guard lock{mu};
            if (!closed) {
                work.push_back(std::move(fn));
            }
        }

        auto close() -> void {
            std::deque<std::function<void()>> dropped;
            const std::lock_guard lock{mu};
            closed = true;
            dropped.swap(work);
        }
    };

    auto post(std::function<void()> fn) -> void { _inbox->post(std::move(fn)); }

    // ── the source (task 28c) ─────────────────────────────────────────────

    [[nodiscard]] static constexpr auto source_chunk_blocks() -> std::uint64_t {
        return (std::uint64_t{1} << source_chunk_shift) / bs;
    }
    [[nodiscard]] auto source_hole(std::uint64_t volume_lba) const -> bool {
        return _p.source_holes.contains(volume_lba / source_chunk_blocks());
    }
    // What a never-written block of the volume reads as.
    [[nodiscard]] auto initial_writer(std::uint64_t volume_lba) const -> std::uint64_t {
        return _p.sourced && !source_hole(volume_lba) ? source_writer : 0;
    }

    auto answer_source() -> void {
        const auto now = clock_type::now();
        while (!_source_due.empty() && std::get<0>(_source_due.front()) <= now) {
            auto [_, chunk, done] = std::move(_source_due.front());
            _source_due.pop_front();
            const auto cb = source_chunk_blocks();
            const auto first = chunk * cb;
            kh::SourceData d;
            if (first < _p.blocks && !source_hole(first)) {
                const auto len = std::min(cb, _p.blocks - first);
                d.data.resize(len * bs);
                for (std::uint64_t b = 0; b < len; ++b) {
                    stamp(std::span{d.data}.subspan(b * bs, bs), source_writer, first + b);
                }
            }
            done(kh::SourceChunk{std::move(d)});
        }
    }

    // Sourced runs end with every chunk of both data replicas hydrated
    // (the walker finishes what the guests never read).
    auto wait_hydrated() -> void {
        const bool done = krg::wait_until(
            [&] {
                step();
                return std::ranges::all_of(_data, [&](std::uint64_t id) {
                    return group(id) != nullptr && group(id)->unhydrated_chunks() == 0;
                });
            },
            10s);
        BOOST_REQUIRE_MESSAGE(done, "seed " << _p.seed << ": hydration did not finish");
        for (const auto& m : _members) {
            if (m.local) {
                const auto st = m.local->hydration_stats();
                _out.hydrated_holes += st.holes;
                _out.hydrated_fetched += st.fetched;
            }
        }
    }

    auto run_inbox() -> void {
        std::deque<std::function<void()>> work;
        {
            const std::lock_guard lock{_inbox->mu};
            work.swap(_inbox->work);
        }
        for (auto& fn : work) {
            fn();
        }
    }

    [[nodiscard]] auto attempt_ms() const -> std::chrono::milliseconds {
        return std::chrono::duration_cast<std::chrono::milliseconds>(_p.attempt_timeout);
    }

    auto node(std::uint64_t id) -> krg::node_t* { return _cluster.nodes[id - 1].get(); }
    auto group(std::uint64_t id) -> kh::StripeGroup* {
        return _cluster.members[id - 1].group.get();
    }

    // One turn of the world: Raft ticks, deferred callbacks, leader duties,
    // the initiator's timeouts and retries, and the lease invariant.
    auto step() -> void {
        _cluster.tick();
        expire_read_errors();
        answer_source();
        run_inbox();
        propose_layout();
        retire_removed();
        deliver_helm();
        advance_compute();
        scrub_step();
        std::size_t lease_holders = 0;
        for (const auto id : _present) {
            auto* n = node(id);
            if (n == nullptr) {
                continue;
            }
            if (n->holds_read_lease()) {
                ++lease_holders;
            }
            if (n->is_leader()) {
                BOOST_REQUIRE_MESSAGE(id != krg::witness_id, "the witness leads");
                if (_leader_terms.insert(n->get_current_term()).second) {
                    _out.leaders.push_back(id);
                }
                report_suspect_to(id);
            }
        }
        BOOST_REQUIRE_MESSAGE(lease_holders <= 1, "two leaders hold read leases at once");
        for (auto& m : _members) {
            if (m.gateway) {
                m.gateway->tick();
            }
        }
        if (_gw) {
            _gw->tick();
            prune_gateway_sessions();
        }
        _out.elections = _leader_terms.size();
        tick_guests();
        std::this_thread::sleep_for(2ms);
    }

    // The gateway's per-part sessions on members, closed in age order once
    // many have piled up (each part's answer comes long before).
    auto prune_gateway_sessions() -> void {
        constexpr std::size_t keep = 256;
        if (_gw_sessions.size() <= keep * 2) {
            return;
        }
        for (std::size_t i = 0; i + keep < _gw_sessions.size(); ++i) {
            const auto [to, incarnation, sid] = _gw_sessions[i];
            auto& m = _members[to - 1];
            if (m.gateway && m.incarnation == incarnation) {
                m.gateway->close_session(sid);
            }
        }
        _gw_sessions.erase(_gw_sessions.begin(),
                           _gw_sessions.end() - static_cast<std::ptrdiff_t>(keep));
    }

    // What task 13's node will relay: members' suspect ranges reach the
    // leader while they can talk to it.
    auto report_suspect_to(std::uint64_t id) -> void {
        auto& m = _members[id - 1];
        if (!m.local) {
            return;
        }
        for (const auto o : _present) {
            if (o != id && group(o) != nullptr && _live[o - 1] && reachable(id, o)) {
                const auto s = group(o)->suspect();
                m.local->report_member_suspect(o, s);
            }
        }
    }

    // A new incarnation of member `id`'s gateway and group, over its node
    // and group as the cluster has them now (none while it is down).
    auto rebuild(std::uint64_t id) -> void {
        auto& m = _members[id - 1];
        m.gateway.reset();
        m.local.reset();
        ++m.incarnation;
        auto* n = node(id);
        auto g = _cluster.members[id - 1].group;
        if (n == nullptr || g == nullptr) {
            return;
        }
        g->set_window_limit(_p.window_limit);
        kh::RaftLocalGroupOptions o;
        o.attempt_timeout = attempt_ms();
        o.fail_slow = sim_fail_slow();
        o.report = [this](const proto::GroupFault& f) {
            // Runs on the driving thread.
            if (f.kind == proto::GroupFaultKind::media_error) {
                ++_out.media_errors;
            } else if (f.kind == proto::GroupFaultKind::fail_slow) {
                _out.fail_slow.push_back(f.suspect);
            } else if (f.kind == proto::GroupFaultKind::checksum_unrepairable) {
                ++_out.unrepairable;
            }
        };
        o.unrepairable_after = 300ms;
        if (_p.sourced) {
            o.fetch_source = [this](const proto::VolumeLayout&, std::uint64_t, std::uint64_t chunk,
                                    std::function<void(kh::SourceChunk)> done) {
                // Runs on the driving thread; answered from step(), later.
                _source_due.emplace_back(clock_type::now() + _p.source_delay, chunk,
                                         std::move(done));
                ++_out.source_fetches;
            };
            o.hydrate_wait = 1500ms;
            o.hydrate_retry = 50ms;
        }
        m.local = std::make_shared<kh::RaftLocalGroup<krg::node_t>>(
            *n, g, [inbox = _inbox](std::function<void()> fn) { inbox->post(std::move(fn)); },
            [this, id](kh::BlockRange r, const std::function<void(kh::PeerCopyResult)>& done) {
                done(peer_copy(id, r));
            },
            o);
        m.gateway = std::make_unique<kh::Gateway>();
        m.gateway->add_group(m.local);
        _scrub[id - 1] = kh::ScrubScheduler{sim_scrub()};
        if (!g->is_witness()) {
            _scrub[id - 1].add(g->group_id(), krg::column_blocks, bs, clock_type::now());
        }
    }

    [[nodiscard]] static auto sim_scrub() -> kh::ScrubOptions {
        kh::ScrubOptions o;
        o.min_rate = std::uint64_t{8} << 20U;
        o.max_rate = o.min_rate;
        o.chunk_bytes = std::uint64_t{64} << 10U;
        return o;
    }

    auto scrub_step() -> void {
        if (!_p.scrub) {
            return;
        }
        const auto now = clock_type::now();
        for (const auto id : _present) {
            auto& m = _members[id - 1];
            if (!_live[id - 1] || !m.local) {
                continue;
            }
            if (const auto t = _scrub[id - 1].next(now)) {
                const auto found = m.local->scrub(t->range);
                _out.scrub_found += found;
                _scrub[id - 1].done(*t, found, now);
            }
        }
    }

    // Bit rot on `id`: a block some guest wrote changes under its CRC.
    auto rot(std::uint64_t id, std::uint64_t lba) -> void {
        auto f = _cluster.members[id - 1].files.open(std::string{krg::store_dir} + "/data", false);
        BOOST_REQUIRE(f.has_value());
        std::array<std::byte, 16> junk{};
        junk.fill(std::byte{0xA5});
        BOOST_REQUIRE((*f)->pwrite((lba * bs) + 64, junk).has_value());
    }

    // The other data replica's content, once its log matches the leader's.
    // `corrupt` when every other data member could answer and its copy
    // reads bad.
    auto peer_copy(std::uint64_t id, kh::BlockRange r) -> kh::PeerCopyResult {
        bool every_copy_bad = true;
        bool every_copy_unvouched = true;
        bool any_suspect = false;
        bool asked = false;
        for (const auto peer : _data) {
            if (peer == id) {
                continue;
            }
            const bool ready = group(peer) != nullptr && _live[peer - 1] && reachable(id, peer) &&
                               _cluster.log_tail(peer) == _cluster.log_tail(id);
            if (!ready) {
                every_copy_bad = false;
                every_copy_unvouched = false;
                continue;
            }
            asked = true;
            auto c = group(peer)->copy_out_checked(r);
            if (c.command) {
                return c;
            }
            every_copy_bad = every_copy_bad && c.corrupt;
            every_copy_unvouched = every_copy_unvouched && (c.corrupt || c.suspect);
            any_suspect = any_suspect || c.suspect;
        }
        const bool corrupt = asked && every_copy_bad;
        return {std::nullopt, corrupt, !corrupt && asked && every_copy_unvouched && any_suspect};
    }

    // ── the initiator ─────────────────────────────────────────────────────

    auto start_op(std::size_t gi) -> void {
        auto& g = _guests_state[gi];
        Op op;
        op.id = _next_op++;
        std::uniform_real_distribution<double> coin(0.0, 1.0);
        op.write = coin(_rng) < _p.write_ratio;
        std::uniform_int_distribution<std::uint64_t> pick_unit(0, (_p.blocks / unit_blocks) - 1);
        std::uniform_int_distribution<std::uint64_t> pick_len(1, 4);
        op.blocks = static_cast<std::uint32_t>(pick_len(_rng));
        std::uniform_int_distribution<std::uint64_t> pick_off(0, unit_blocks - op.blocks);
        op.lba = (pick_unit(_rng) * unit_blocks) + pick_off(_rng);
        for (std::uint64_t b = op.lba; b < op.lba + op.blocks; ++b) {
            if (_block_ops[b] >= workload_ops_per_block) {
                return;  // that block has enough history; pick again next turn
            }
        }
        for (std::uint64_t b = op.lba; b < op.lba + op.blocks; ++b) {
            ++_block_ops[b];
        }
        if (op.write && touches(_rotted, op.lba, op.blocks)) {
            // A rotted block stays rotted until scrub, a read or the
            // leader's loss record deals with it: a guest write in place
            // would mend it silently and the case would test nothing.
            op.write = false;
        }
        if (op.write && write_in_flight(op.lba, op.blocks)) {
            // Guests, like the file systems they run, never keep two
            // writes to one block in flight: an initiator resends a write
            // after a lost answer, so overlapping writes may each apply
            // more than once, in any order (the device gives no ordering
            // between them). Reads may overlap anything.
            op.write = false;
        }
        op.invoked = clock_type::now();
        g.busy = true;
        g.op = op.id;
        g.data.assign(std::size_t{op.blocks} * bs, std::byte{0});
        if (op.write) {
            for (std::uint32_t b = 0; b < op.blocks; ++b) {
                stamp(std::span{g.data}.subspan(std::size_t{b} * bs, bs), op.id, op.lba + b);
            }
        }
        _ops[op.id] = std::move(op);
        _op_guest[g.op] = gi;
        send(gi);
    }

    [[nodiscard]] auto write_in_flight(std::uint64_t lba, std::uint32_t blocks) const -> bool {
        return std::ranges::any_of(_guests_state, [&](const Guest& other) {
            if (!other.busy) {
                return false;
            }
            const auto& o = _ops.at(other.op);
            return o.write && o.lba < lba + blocks && lba < o.lba + o.blocks;
        });
    }

    // Where guest requests go: the gateway node while the helm's newest
    // layout names it, else the members (task 15: initiators move their
    // sessions when the layout does, resending what was unanswered).
    [[nodiscard]] auto front(std::uint64_t target) -> std::pair<kh::Gateway*, std::uint64_t> {
        if (target == gateway_id) {
            return {_gw.get(), _gw_incarnation};
        }
        auto& m = _members[target - 1];
        return {m.gateway.get(), m.incarnation};
    }

    auto send(std::size_t gi) -> void {
        auto& g = _guests_state[gi];
        if (guests_split()) {
            g.target = gateway_id;
        } else if (g.target == gateway_id) {
            g.target = _data[0];
        }
        const auto target = g.target;
        const auto [gateway, incarnation] = front(target);
        const auto now = clock_type::now();
        auto& ss = g.sessions[target - 1];
        if (ss.incarnation != incarnation ||
            (ss.state == Session::State::hello_sent && now - ss.hello_at > _p.attempt_timeout)) {
            ss = Session{};  // that incarnation is gone, or its HELLO went unanswered
        }
        if (!_initiator_link[target - 1] || gateway == nullptr) {
            // Nothing reaches the member: the attempt times out.
            g.attempt = Attempt{.op = g.op, .node = target, .request = {}, .sent = now};
            return;
        }
        if (ss.state != Session::State::open) {
            if (ss.state == Session::State::none) {
                ss.incarnation = incarnation;
                ss.id = gateway->open_session(_att.server_id, responder(gi, target, incarnation));
                ss.state = Session::State::hello_sent;
                ss.hello_at = now;
                auto h = header(proto::HoldV2Opcode::hello);
                h.request_id = 0;
                auto bytes = proto::encode_hold_v2_frame(
                    {.header = h, .payload = proto::HoldV2Hello{proto::HoldV2Role::initiator}});
                BOOST_REQUIRE(bytes.has_value());
                BOOST_REQUIRE(gateway->on_frame(ss.id, *bytes).has_value());
            }
            g.retry_at = now + 2ms;  // send once the session is open
            return;
        }
        const auto& op = _ops.at(g.op);
        auto h = header(op.write ? proto::HoldV2Opcode::write : proto::HoldV2Opcode::read);
        h.request_id = (g.op << 8U) | (_attempts++ & 0xFFU);
        h.blocks = op.blocks;
        h.lba = op.lba;
        h.group_id = khold_test::first_group_id;
        proto::HoldV2Payload payload = std::monostate{};
        Bytes crcs;
        if (op.write) {
            crcs = crc_bytes(g.data);
            payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = g.data};
        }
        auto bytes = proto::encode_hold_v2_frame({.header = h, .payload = payload});
        BOOST_REQUIRE(bytes.has_value());
        g.attempt = Attempt{.op = g.op, .node = target, .request = *bytes, .sent = now};
        BOOST_REQUIRE(gateway->on_frame(ss.id, *bytes).has_value());
    }

    [[nodiscard]] auto header(proto::HoldV2Opcode op) const -> proto::HoldV2Header {
        proto::HoldV2Header h;
        h.opcode = op;
        h.volume_id = khold_test::volume_id;
        h.epoch = _helm_epoch;
        h.attachment_id = _att.attachment_id;
        h.generation = _att.generation;
        return h;
    }

    // A session's Send: the answer travels back over the initiator's link,
    // one turn later.
    auto responder(std::size_t gi, std::uint64_t member, std::uint64_t incarnation)
        -> kh::Gateway::Send {
        return [inbox = _inbox, this, gi, member, incarnation](Bytes b) {
            inbox->post([this, gi, member, incarnation, b = std::move(b)]() mutable {
                deliver(gi, member, incarnation, std::move(b));
            });
        };
    }

    // The member's answer reaches the initiator (if its link is up).
    auto deliver(std::size_t gi, std::uint64_t member, std::uint64_t incarnation, Bytes frame)
        -> void {
        if (!_initiator_link[member - 1]) {
            return;
        }
        auto f = proto::decode_hold_v2_frame(frame);
        BOOST_REQUIRE(f.has_value());
        BOOST_REQUIRE(proto::is_response(f->header));
        auto& g = _guests_state[gi];
        if (f->header.opcode == proto::HoldV2Opcode::hello_ok) {
            auto& ss = g.sessions[member - 1];
            if (ss.incarnation == incarnation && ss.state == Session::State::hello_sent) {
                // Refused (a member fresh from a restart has no layout yet,
                // or an older one): HELLO again later.
                ss.state = f->header.status == proto::HoldV2Status::ok ? Session::State::open
                                                                       : Session::State::none;
            }
            return;
        }
        const auto op = f->header.request_id >> 8U;
        if (_late.contains(op)) {
            _out.late_answers.push_back(f->header.status);
            return;
        }
        if (f->header.status == proto::HoldV2Status::stale_epoch) {
            ++_out.stale_epochs;
        }
        if (!g.busy || g.op != op || !g.attempt || g.attempt->node != member) {
            return;  // an answer to an attempt already given up on
        }
        auto& o = _ops.at(op);
        const auto status = f->header.status;
        g.last_status = status;
        if (status == proto::HoldV2Status::ok) {
            if (!o.write) {
                const auto& d = std::get<proto::BlockData>(f->payload);
                for (std::uint32_t b = 0; b < o.blocks; ++b) {
                    const auto block = d.data.subspan(std::size_t{b} * bs, bs);
                    BOOST_REQUIRE_MESSAGE(ak::crc32c::of(block) == crc_at(d.crcs, b),
                                          "a read returned a block whose CRC does not match");
                    o.got.push_back(writer_of(block, o.lba + b));
                }
            }
            if (member == gateway_id) {
                ++_out.via_gateway;
            }
            complete(gi, true);
            return;
        }
        switch (status) {
            case proto::HoldV2Status::io_suspended:
                if (o.write) {
                    o.maybe_applied = true;
                }
                [[fallthrough]];
            case proto::HoldV2Status::not_leader: {
                // Follow the redirect when it names a data member; it only
                // ever names layout members (the gateway checks).
                const auto* r = std::get_if<proto::HoldV2Redirect>(&f->payload);
                const auto named = r != nullptr ? r->leader_server : 0;
                BOOST_REQUIRE_MESSAGE(named == 0 || is_data_ever(named),
                                      "a redirect named " << named);
                g.target = named != 0 ? named : other_data(g.target);
            }
                [[fallthrough]];
            case proto::HoldV2Status::stale_epoch:
                // A member that has not yet applied the layout's entry
                // (fresh from a restart) refuses it; the guest's helm
                // already holds the newest layout, so it resends
                // (design: "waits for its helm's layout; resends").
            case proto::HoldV2Status::unknown_group:
                // A gateway node the controller just dropped from the
                // layout (task 15): the helm's next layout moves the
                // guest back to the members, and it resends.
            case proto::HoldV2Status::repairing:
                if (status == proto::HoldV2Status::repairing) {
                    ++_out.repairing;
                }
            case proto::HoldV2Status::throttled:
                g.attempt.reset();
                g.retry_at = clock_type::now() + 20ms;
                return;
            case proto::HoldV2Status::io_error:
                // Requirement 8.4: a block no replica could mend fails the
                // read, only where the world rotted every copy.
                BOOST_REQUIRE_MESSAGE(!o.write && (touches_lost(o.lba, o.blocks) || _p.impaired),
                                      "op " << op << " failed with io_error");
                ++_out.io_errors;
                complete(gi, false);
                return;
            case proto::HoldV2Status::no_space:
                // Refused before the log (Requirement 4.5): this write
                // only fails, and never takes effect.
                BOOST_REQUIRE(o.write);
                ++_out.no_space;
                complete(gi, false);
                return;
            default:
                BOOST_ERROR("op " << op << " failed with status " << static_cast<int>(status));
                complete(gi, false);
        }
    }

    auto complete(std::size_t gi, bool ok) -> void {
        auto& g = _guests_state[gi];
        auto& o = _ops.at(g.op);
        o.ok = ok;
        o.completed = clock_type::now();
        ++_out.ops;
        if (_controller_down || !_controller_cut.empty()) {
            ++_out.ops_without_controller;
        }
        if (ok) {
            ++(o.write ? _out.acked_writes : _out.ok_reads);
            if (o.write) {
                for (std::uint32_t b = 0; b < o.blocks; ++b) {
                    _acked_blocks.insert(o.lba + b);
                    // Rewritten: no longer lost wherever it rotted, if the
                    // write began after the rot. One already in flight may
                    // have reached every store first, and the rot then
                    // spoiled its bytes too: the block stays lost.
                    const auto rot = _lost_expected.find(o.lba + b);
                    if (rot != _lost_expected.end() && o.invoked > rot->second) {
                        _lost_expected.erase(rot);
                    }
                }
            }
        }
        g.busy = false;
        g.attempt.reset();
    }

    [[nodiscard]] static auto touches(const std::set<std::uint64_t>& set, std::uint64_t lba,
                                      std::uint32_t blocks) -> bool {
        const auto it = set.lower_bound(lba);
        return it != set.end() && *it < lba + blocks;
    }
    [[nodiscard]] auto touches_lost(std::uint64_t lba, std::uint32_t blocks) const -> bool {
        const auto it = _lost_expected.lower_bound(lba);
        return it != _lost_expected.end() && it->first < lba + blocks;
    }

    auto tick_guests() -> void {
        const auto now = clock_type::now();
        for (std::size_t gi = 0; gi < _guests_state.size(); ++gi) {
            auto& g = _guests_state[gi];
            if (!g.busy) {
                continue;
            }
            auto& o = _ops.at(g.op);
            if (now - o.invoked > _p.op_deadline) {
                if (o.write && g.attempt) {
                    o.maybe_applied = true;  // its last attempt may yet commit
                }
                complete(gi, false);
                continue;
            }
            if (g.attempt && now - g.attempt->sent > _p.attempt_timeout + 100ms) {
                if (o.write) {
                    o.maybe_applied = true;
                }
                g.target = other_data(g.target);
                g.attempt.reset();
                g.retry_at = now;
            }
            if (!g.attempt && now >= g.retry_at) {
                send(gi);
            }
        }
    }

    auto drain(clock_type::duration budget) -> void {
        const auto end = clock_type::now() + budget;
        while (clock_type::now() < end &&
               std::ranges::any_of(_guests_state, [](const Guest& g) { return g.busy; })) {
            step();
        }
        BOOST_REQUIRE_MESSAGE(
            std::ranges::none_of(_guests_state, [](const Guest& g) { return g.busy; }),
            "an op outlived its deadline");
    }

    // ── faults ────────────────────────────────────────────────────────────

    auto random_gap() -> clock_type::duration {
        std::exponential_distribution<double> gap(1.0);
        const auto mean = std::chrono::duration<double>(*_p.fault_every);
        return std::chrono::duration_cast<clock_type::duration>(mean * gap(_rng));
    }

    // Whether `f` (a random fault) takes a data member down or cuts it off
    // from a peer. The node is 0 (the leader) or a node id.
    [[nodiscard]] auto cuts_off_a_data_member(const Fault& f) -> bool {
        switch (f.kind) {
            case Fault::Kind::crash:
            case Fault::Kind::stop:
            case Fault::Kind::isolate:
            case Fault::Kind::cut_one_way:
            case Fault::Kind::lossy:
                break;
            default:
                return false;
        }
        const auto touches = [&](std::uint64_t id) {
            return id == 0 || std::ranges::find(_data, id) != _data.end();
        };
        return touches(f.node) || (f.kind != Fault::Kind::crash && f.kind != Fault::Kind::stop &&
                                   f.kind != Fault::Kind::isolate && touches(f.other));
    }

    // Whether both data replicas hold everything: live, healthy stores,
    // nothing suspect, no drive faults and no lagging mark.
    [[nodiscard]] auto redundant() -> bool {
        for (const auto id : _data) {
            auto* g = group(id);
            if (!_live[id - 1] || g == nullptr || g->failed() || !g->suspect().empty() ||
                !_file_faults[id - 1].empty()) {
                return false;
            }
        }
        auto* l = _cluster.leader();
        return l != nullptr && l->lagging_members().empty();
    }

    auto random_fault() -> Fault {
        std::uniform_int_distribution<int> kind(0, 8);
        std::uniform_int_distribution<std::uint64_t> pick(1, 3);
        Fault f;
        f.node = pick(_rng);
        f.other = f.node % 3 + 1;
        switch (kind(_rng)) {
            case 0:
                f.kind = Fault::Kind::crash;
                f.power_loss = std::bernoulli_distribution{0.5}(_rng);
                break;
            case 1:
                f.kind = Fault::Kind::isolate;
                break;
            case 2:
                f.kind = Fault::Kind::cut_one_way;
                break;
            case 3:
                f.kind = Fault::Kind::lossy;
                break;
            case 4:
                f.kind = Fault::Kind::cut_initiator;
                f.node = _data[std::uniform_int_distribution<std::uint64_t>{1, 2}(_rng)-1];
                break;
            case 7:
                f.kind = Fault::Kind::eio_read;
                f.node = _data[std::uniform_int_distribution<std::uint64_t>{1, 2}(_rng)-1];
                break;
            case 8: {
                // A failed store or a slow disk stays until the end of the
                // run, so keep these rarer than the rest.
                const auto u = std::uniform_real_distribution<double>{0.0, 1.0}(_rng);
                if (u < 0.3) {
                    f.kind = Fault::Kind::eio_write;
                    f.node = _data[std::uniform_int_distribution<std::uint64_t>{1, 2}(_rng)-1];
                } else if (u < 0.5) {
                    f.kind = Fault::Kind::slow_disk;  // the witness's too
                } else if (u < 0.65) {
                    // Task 15: the controller moves the volume between
                    // co-located and split layouts under the other faults.
                    f.kind = _layout.gateways.empty() ? Fault::Kind::split : Fault::Kind::colocate;
                } else {
                    f.kind = Fault::Kind::heal;
                }
                break;
            }
            default:
                f.kind = Fault::Kind::heal;
                break;
        }
        return f;
    }

    auto reachable(std::uint64_t a, std::uint64_t b) const -> bool {
        return !_cut.contains({a, b}) && !_cut.contains({b, a});
    }

    // Node 0 in a fault means "whoever leads now" (node 1 when nobody
    // does), and the same node again for a later fault that names 0;
    // `other` 0 in a one-way cut means every other member.
    auto inject(Fault f) -> void {
        ++_out.faults;
        if (f.node == 0) {
            if (f.kind == Fault::Kind::start && _last_aimed != 0) {
                f.node = _last_aimed;
            } else {
                auto* l = _cluster.leader();
                f.node = l != nullptr ? l->get_node_id() : 1;
                _last_aimed = f.node;
            }
        }
        if (f.node == last_hit) {
            f.node = _out.fault_nodes.empty() ? _data.front() : _out.fault_nodes.back();
        }
        if (f.node == data_follower) {
            auto* l = _cluster.leader();
            f.node = l != nullptr ? other_data(l->get_node_id()) : _data.front();
        }
        if (f.node == gateway_id) {
            // The gateway-only node restarts: its sessions, routes and
            // forwards in flight are gone; the controller's layout is back
            // at once. Late forward answers still land on the old objects.
            if (f.kind == Fault::Kind::crash && _gw) {
                _fault_log.push_back(describe(f));
                _gw_dead.emplace_back(std::move(_gw), std::move(_gw_group));
                _routes = std::make_shared<kh::RouteCache>();
                ++_gw_incarnation;
                if (!_layout.gateways.empty()) {
                    refresh_gateway(_layout);
                }
            }
            return;
        }
        if (std::ranges::find(_present, f.node) == _present.end() && f.kind != Fault::Kind::start) {
            return;  // moved away and stopped
        }
        if (f.kind == Fault::Kind::cut_one_way && f.other == 0) {
            for (const auto o : _present) {
                if (o != f.node) {
                    cut(f.node, o);
                }
            }
            return;
        }
        if (_controller_down && controller_action(f.kind)) {
            _fault_log.push_back(describe(f) + " (waits for the controller)");
            _deferred.push_back(f);
            ++_out.deferred_actions;
            return;
        }
        _fault_log.push_back(describe(f));
        _out.fault_nodes.push_back(f.node);
        switch (f.kind) {
            case Fault::Kind::controller_down:
                _controller_down = true;
                break;
            case Fault::Kind::controller_cut:
                _controller_cut.insert(f.node);
                break;
            case Fault::Kind::crash:
                restart(f.node, f.power_loss);
                break;
            case Fault::Kind::stop:
                if (!_live[f.node - 1]) {
                    break;
                }
                _cluster.crash(f.node);
                rebuild(f.node);  // nothing runs there now
                _live[f.node - 1] = false;
                if (f.power_loss) {
                    _cluster.members[f.node - 1].files.crash(_rng());
                }
                break;
            case Fault::Kind::start:
                if (!_live[f.node - 1]) {
                    start(f.node);
                }
                break;
            case Fault::Kind::isolate:
                for (const auto o : _present) {
                    if (o != f.node) {
                        cut(f.node, o);
                        cut(o, f.node);
                    }
                }
                break;
            case Fault::Kind::cut_one_way:
                cut(f.node, f.other);
                break;
            case Fault::Kind::lossy:
                _cluster.sim.add_edge(krg::name(f.node), krg::name(f.other),
                                      network_simulator::NetworkEdge{5ms, 0.8});
                _cluster.sim.add_edge(krg::name(f.other), krg::name(f.node),
                                      network_simulator::NetworkEdge{3ms, 0.9});
                break;
            case Fault::Kind::cut_initiator:
                _initiator_link[f.node - 1] = false;
                break;
            case Fault::Kind::eio_write:
                add_file_fault(f.node, {.path_suffix = "data", .op = kh::MemOp::write});
                break;
            case Fault::Kind::log_full: {
                auto& log = *_cluster.members[f.node - 1].log;
                const std::lock_guard lock(log.mu);
                log.full = true;
                break;
            }
            case Fault::Kind::eio_read: {
                const kh::MemFault fault{.path_suffix = "data", .op = kh::MemOp::read};
                add_file_fault(f.node, fault);
                _expiring.push_back({clock_type::now() + read_error_life, f.node});
                break;
            }
            case Fault::Kind::slow_disk:
                for (const char* file : {"data", "meta"}) {
                    add_file_fault(f.node, {.path_suffix = file,
                                            .op = kh::MemOp::sync,
                                            .error = 0,
                                            .delay = slow_disk_delay});
                }
                break;
            case Fault::Kind::heal:
                heal_links();
                controller_back();
                break;
            case Fault::Kind::replace:
                replace(f.node);
                break;
            case Fault::Kind::move_back:
                move_back();
                break;
            case Fault::Kind::layout_bump: {
                auto next = _layout;
                ++next.epoch;
                ++next.qos.burst_iops;
                set_layout(next);
                break;
            }
            case Fault::Kind::split:
            case Fault::Kind::colocate: {
                auto next = _layout;
                ++next.epoch;
                next.gateways.clear();
                if (f.kind == Fault::Kind::split) {
                    next.gateways.push_back(
                        {gateway_id, khold_test::endpoint(gateway_id), khold_test::port});
                }
                set_layout(next);
                break;
            }
            case Fault::Kind::compute_loss:
                lose_compute();
                break;
            case Fault::Kind::bit_rot: {
                // A block with an acknowledged write; the first one after a
                // random start, so the seed picks it.
                std::uniform_int_distribution<std::uint64_t> start(0, _p.blocks - 1);
                const auto from = start(_rng);
                std::optional<std::uint64_t> lba;
                for (std::uint64_t i = 0; i < _p.blocks && !lba; ++i) {
                    const auto b = (from + i) % _p.blocks;
                    if (_acked_blocks.contains(b) && !_rotted.contains(b)) {
                        lba = b;
                    }
                }
                if (!lba) {
                    break;
                }
                _rotted.insert(*lba);
                if (f.everywhere) {
                    _lost_expected.insert_or_assign(*lba, clock_type::now());
                    for (const auto d : _data) {
                        rot(d, *lba);
                    }
                } else {
                    rot(f.node, *lba);
                }
                break;
            }
            case Fault::Kind::drive_full: {
                auto& files = _cluster.members[f.node - 1].files;
                files.set_capacity(files.used_pages() * kh::MemFileLayer::page_size);
                break;
            }
        }
    }

    // ── layouts as guests see them, and the compute server ──────────────

    // A new layout for the members (through the leader) and, after the
    // helm delay, for the attached compute server's guests.
    auto set_layout(const proto::VolumeLayout& next) -> void {
        _layout = next;
        _layout_due = true;
        _helm_pending = next.epoch;
        _split_at[next.epoch] = !next.gateways.empty();
        refresh_gateway(next);
    }
    // The controller sends a layout to the compute server's helm only once
    // the group committed it (members first, controller.hpp publish()); the
    // helm then takes `helm_delay`.
    auto deliver_helm() -> void {
        if (_helm_pending) {
            const bool committed = std::ranges::any_of(_present, [&](std::uint64_t id) {
                const auto* g = _live[id - 1] ? group(id) : nullptr;
                return g != nullptr && g->layout_epoch() >= *_helm_pending;
            });
            if (committed) {
                _out.layout_commits.emplace_back(
                    *_helm_pending,
                    std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - _t0)
                        .count());
                _helm_due = {*_helm_pending, clock_type::now() + _p.helm_delay};
                _helm_pending.reset();
            }
        }
        if (_helm_due && clock_type::now() >= _helm_due->second) {
            _helm_epoch = std::max(_helm_epoch, _helm_due->first);
            _helm_due.reset();
        }
    }
    // Whether the layout the guests' helm delivered last names the gateway.
    [[nodiscard]] auto guests_split() const -> bool {
        const auto it = _split_at.find(_helm_epoch);
        return it != _split_at.end() && it->second;
    }

    // ── the gateway node of a split layout (task 15) ───────────────────────

    // The controller's layout reaches the gateway node at once: it serves
    // the volume while a layout names it, and nothing once one drops it.
    auto refresh_gateway(const proto::VolumeLayout& l) -> void {
        if (!_gw) {
            _gw = std::make_unique<kh::Gateway>();
        }
        const auto id = khold_test::first_group_id;
        if (l.gateways.empty()) {
            _gw->remove_group(id);
            _gw_group.reset();
            return;
        }
        if (_gw_group) {
            _gw_group->set_layout(l);
            return;
        }
        kh::ForwardOptions fo;
        fo.deadline = std::chrono::duration_cast<std::chrono::milliseconds>(_p.attempt_timeout);
        _gw_group = std::make_shared<kh::ForwardGroup>(
            id, l,
            [this](const proto::LayoutMember& to, const proto::VolumeLayout& layout,
                   const kh::Part& part, kh::ForwardDone done) {
                // One hop to the member, one back.
                post([this, to = to.server_id, epoch = layout.epoch, part,
                      done = std::move(done)]() mutable {
                    forward_to(to, epoch, part, std::move(done));
                });
            },
            [inbox = _inbox](std::function<void()> fn) { inbox->post(std::move(fn)); }, _routes,
            _forward_stats, fo);
        _gw->add_group(_gw_group);
    }

    // The gateway's internal session to member `to`: HELLO with role
    // gateway at `epoch`, the part, its answer; a session per part.
    auto forward_to(std::uint64_t to, std::uint64_t epoch, const kh::Part& part,
                    kh::ForwardDone done) -> void {
        auto* m = to >= 1 && to <= krg::max_members ? &_members[to - 1] : nullptr;
        if (m == nullptr || !m->gateway || !_initiator_link[to - 1]) {
            done(std::unexpected(std::string("member unreachable")));
            return;
        }
        struct State {
            bool hello_done{false};
            kh::ForwardDone done;
        };
        auto st = std::make_shared<State>(State{false, std::move(done)});
        auto* gw = m->gateway.get();
        const auto sid = gw->open_session(
            gateway_id, [inbox = _inbox, st, incarnation = m->incarnation, this, to](Bytes b) {
                inbox->post([st, b = std::move(b), this, to, incarnation] {
                    const auto f = proto::decode_hold_v2_frame(b);
                    if (!st->hello_done) {
                        st->hello_done = true;
                        if (!f || f->header.status != proto::HoldV2Status::ok) {
                            st->done(std::unexpected(std::string("gateway HELLO refused")));
                            st->done = nullptr;
                        }
                        return;
                    }
                    if (!st->done) {
                        return;
                    }
                    if (!f || !_initiator_link[to - 1] ||
                        _members[to - 1].incarnation != incarnation) {
                        st->done(std::unexpected(std::string("answer lost")));
                        return;
                    }
                    kh::ForwardAnswer a;
                    a.header = f->header;
                    if (const auto* r = std::get_if<proto::HoldV2Redirect>(&f->payload)) {
                        a.redirect = *r;
                    }
                    if (const auto* d = std::get_if<proto::BlockData>(&f->payload)) {
                        a.data.assign(d->data.begin(), d->data.end());
                        for (std::uint32_t i = 0; i < f->header.blocks; ++i) {
                            a.crcs.push_back(crc_at(d->crcs, i));
                        }
                    }
                    st->done(std::move(a));
                });
            });
        _gw_sessions.emplace_back(to, m->incarnation, sid);
        proto::HoldV2Frame hello;
        hello.header.opcode = proto::HoldV2Opcode::hello;
        hello.header.volume_id = khold_test::volume_id;
        hello.header.epoch = epoch;
        hello.payload = proto::HoldV2Hello{proto::HoldV2Role::gateway};
        (void)gw->on_frame(sid, *proto::encode_hold_v2_frame(hello));
        proto::HoldV2Frame f;
        f.header = part.header;
        Bytes crcs;
        if (part.header.opcode == proto::HoldV2Opcode::write) {
            crcs = crc_bytes(part.data);
            f.payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = part.data};
        }
        (void)gw->on_frame(sid, *proto::encode_hold_v2_frame(f));
    }

    // The compute server dies (design "Compute server dies"): its ops end
    // unanswered, and the controller retires its generation in a layout
    // without it. Requests it sent just before dying, still in the
    // network, are the late writes: new ops that reach the leader only
    // once every member applied the fence, and must never take effect.
    auto lose_compute() -> void {
        if (_compute != Compute::attached) {
            return;
        }
        for (std::size_t gi = 0; gi < _guests_state.size(); ++gi) {
            auto& g = _guests_state[gi];
            if (g.busy) {
                if (_ops.at(g.op).write && g.attempt) {
                    _ops.at(g.op).maybe_applied = true;
                }
                complete(gi, false);
            }
        }
        _compute = Compute::detaching;
        auto next = _layout;
        ++next.epoch;
        next.attachments.clear();
        _fence_epoch = next.epoch;
        _layout = next;
        _layout_due = true;  // the dead server's helm learns nothing more
    }

    auto advance_compute() -> void {
        if (_compute != Compute::detaching) {
            return;
        }
        for (const auto id : _present) {
            if (_live[id - 1] &&
                (group(id) == nullptr || group(id)->layout_epoch() < _fence_epoch)) {
                return;  // not fenced everywhere yet
            }
        }
        send_late_writes();
        // A new compute server attaches with the next generation; its
        // guests open new sessions.
        auto next = _layout;
        ++next.epoch;
        _att = {.attachment_id = _att.attachment_id + 1,
                .server_id = replacement_compute,
                .generation = _att.generation + 1,
                .mode = proto::AttachMode::rw};
        next.attachments = {_att};
        set_layout(next);
        for (auto& g : _guests_state) {
            g.sessions = {};
        }
        _compute = Compute::attached;
    }

    // The dead server's requests in flight: half still carry the epoch it
    // knew (stale_epoch), half the fence's epoch, as if it had learned it
    // from a stale_epoch answer (fenced by generation).
    auto send_late_writes() -> void {
        auto* l = _cluster.leader();
        if (l == nullptr) {
            return;
        }
        const auto id = l->get_node_id();
        auto& m = _members[id - 1];
        if (!m.gateway) {
            return;
        }
        for (std::size_t gi = 0; gi < _guests_state.size(); ++gi) {
            const auto& ss = _guests_state[gi].sessions[id - 1];
            if (ss.state != Session::State::open || ss.incarnation != m.incarnation) {
                continue;
            }
            Op op;
            op.id = _next_op++;
            op.write = true;
            op.lba = gi * unit_blocks;  // one block per guest, in its own unit
            op.blocks = 1;
            op.invoked = clock_type::now();
            op.completed = op.invoked;  // never acknowledged: it failed
            Bytes data(bs);
            stamp(data, op.id, op.lba);
            const auto crcs = crc_bytes(data);
            auto h = header(proto::HoldV2Opcode::write);
            h.epoch = gi % 2 == 0 ? _fence_epoch : _fence_epoch - 1;
            h.request_id = op.id << 8U;
            h.blocks = 1;
            h.lba = op.lba;
            h.group_id = khold_test::first_group_id;
            auto bytes = proto::encode_hold_v2_frame(
                {.header = h,
                 .payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = data}});
            BOOST_REQUIRE(bytes.has_value());
            _late.insert(op.id);
            ++_block_ops[op.lba];
            _ops[op.id] = std::move(op);
            BOOST_REQUIRE(m.gateway->on_frame(ss.id, *bytes).has_value());
        }
    }

    // ── membership (task 10: moves, drive and server loss) ─────────────────

    // The controller's move of data member `x` to the spare: a layout one
    // epoch newer naming the spare in its place, proposed through whoever
    // leads (propose_layout, from step()), and the spare's node started.
    // The leader's membership driver does the rest: learner, rebuild,
    // promotion, then `x`'s removal, handing leadership over first when
    // `x` leads.
    auto replace(std::uint64_t x) -> void {
        if (std::ranges::find(_present, krg::spare_id) != _present.end()) {
            return;
        }
        move(x, krg::spare_id);
    }
    // The move back (task 15, "both ways"): the replica the spare took
    // returns to a server that left the group, now with a wiped drive.
    auto move_back() -> void {
        if (std::ranges::find(_data, krg::spare_id) == _data.end() || !_retiring.empty()) {
            return;
        }
        for (const std::uint64_t y : {std::uint64_t{1}, std::uint64_t{2}}) {
            if (std::ranges::find(_present, y) == _present.end()) {
                move(krg::spare_id, y);
                return;
            }
        }
    }
    auto move(std::uint64_t x, std::uint64_t to) -> void {
        if (std::ranges::find(_data, x) == _data.end()) {
            return;
        }
        auto next = _layout;
        ++next.epoch;
        for (auto& g : next.groups) {
            for (auto& m : g.members) {
                if (m.server_id == x) {
                    m.server_id = to;
                    m.endpoint = khold_test::endpoint(to);
                }
            }
            std::ranges::sort(g.members, {}, &proto::LayoutMember::server_id);
        }
        set_layout(next);
        if (to == krg::spare_id) {
            _cluster.add_spare();
        } else {
            _cluster.rejoin(to);
        }
        _present.push_back(to);
        _live[to - 1] = true;
        rebuild(to);
        std::ranges::replace(_data, x, to);
        if (!is_data_ever(to)) {
            _ever_data.push_back(to);
        }
        _retiring.push_back(x);
    }

    auto propose_layout() -> void {
        auto* l = _cluster.leader();
        const auto now = clock_type::now();
        if (!_layout_due || l == nullptr || now < _layout_retry ||
            _controller_cut.contains(l->get_node_id())) {
            return;
        }
        if (group(l->get_node_id())->layout_epoch() >= _layout.epoch) {
            _layout_due = false;
            return;
        }
        kh::GroupCommand c;
        c.kind = kh::CommandKind::layout;
        c.payload = khold_test::frame(_layout);
        l->submit_command(kh::encode_command(c), attempt_ms())
            .thenValue([](auto&&) {})
            .thenError([](const std::exception_ptr&) {})
            .detach();
        _layout_retry = now + 300ms;
    }

    // A member the layout moved away from stops once the configuration in
    // force no longer holds it, as task 13's node would drop the group.
    auto retire_removed() -> void {
        auto* l = _cluster.leader();
        if (_retiring.empty() || l == nullptr) {
            return;
        }
        const auto cfg = l->current_configuration();
        if (cfg.is_joint_consensus()) {
            return;
        }
        std::erase_if(_retiring, [&](std::uint64_t x) {
            if (std::ranges::find(cfg.nodes(), x) != cfg.nodes().end() ||
                std::ranges::find(cfg.learners(), x) != cfg.learners().end()) {
                return false;
            }
            _members[x - 1].gateway.reset();
            _members[x - 1].local.reset();
            _cluster.crash(x);
            _live[x - 1] = false;
            set_file_faults(x, {});
            std::erase(_present, x);
            return true;
        });
    }

    // The configuration in force is the layout's: its data members and the
    // witness vote, nobody else is in it, and the moved member stopped.
    [[nodiscard]] auto membership_done(krg::node_t& l) const -> bool {
        const auto cfg = l.current_configuration();
        auto voters = cfg.nodes();
        std::ranges::sort(voters);
        std::vector<std::uint64_t> want = _data;
        want.push_back(krg::witness_id);
        std::ranges::sort(want);
        return !cfg.is_joint_consensus() && cfg.learners().empty() && voters == want &&
               _retiring.empty() && !_layout_due;
    }

    [[nodiscard]] auto other_data(std::uint64_t id) const -> std::uint64_t {
        return _data[0] == id ? _data[1] : _data[0];
    }
    [[nodiscard]] auto is_data_ever(std::uint64_t id) const -> bool {
        return std::ranges::find(_ever_data, id) != _ever_data.end();
    }

    [[nodiscard]] auto describe(const Fault& f) const -> std::string {
        static constexpr std::array<const char*, 22> names = {
            "crash",     "isolate",         "cut_one_way",    "lossy",      "heal",      "stop",
            "start",     "cut_initiator",   "eio_write",      "eio_read",   "slow_disk", "replace",
            "move_back", "layout_bump",     "compute_loss",   "drive_full", "bit_rot",   "split",
            "colocate",  "controller_down", "controller_cut", "log_full"};
        std::ostringstream os;
        os << std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - _t0).count()
           << "ms " << names.at(static_cast<std::size_t>(f.kind)) << " " << f.node;
        if (f.kind == Fault::Kind::cut_one_way || f.kind == Fault::Kind::lossy) {
            os << "->" << f.other;
        }
        if (f.power_loss) {
            os << " power_loss";
        }
        return os.str();
    }

    // Each member's injected file faults, so one can expire alone.
    auto add_file_fault(std::uint64_t id, kh::MemFault f) -> void {
        _file_faults[id - 1].push_back(f);
        _cluster.members[id - 1].files.add_fault(std::move(f));
    }
    auto set_file_faults(std::uint64_t id, std::vector<kh::MemFault> faults) -> void {
        auto& files = _cluster.members[id - 1].files;
        files.clear_faults();
        for (const auto& f : faults) {
            files.add_fault(f);
        }
        _file_faults[id - 1] = std::move(faults);
    }
    // Read errors end after `read_error_life` (the drive remaps the block).
    auto expire_read_errors() -> void {
        const auto now = clock_type::now();
        while (!_expiring.empty() && _expiring.front().first <= now) {
            const auto id = _expiring.front().second;
            _expiring.pop_front();
            auto kept = _file_faults[id - 1];
            const auto it = std::ranges::find(kept, kh::MemOp::read, &kh::MemFault::op);
            if (it != kept.end()) {
                kept.erase(it);
            }
            set_file_faults(id, std::move(kept));
        }
    }

    auto cut(std::uint64_t a, std::uint64_t b) -> void {
        _cluster.sim.remove_edge(krg::name(a), krg::name(b));
        _cut.insert({a, b});
    }

    auto heal_links() -> void {
        _cluster.heal();
        _cut.clear();
        _initiator_link.fill(true);
    }

    [[nodiscard]] static auto controller_action(Fault::Kind k) -> bool {
        using K = Fault::Kind;
        return k == K::replace || k == K::move_back || k == K::layout_bump ||
               k == K::compute_loss || k == K::split || k == K::colocate;
    }
    // The controller is back and reaches every member: what waited runs.
    auto controller_back() -> void {
        _controller_cut.clear();
        if (!_controller_down) {
            return;
        }
        _controller_down = false;
        auto waiting = std::move(_deferred);
        _deferred.clear();
        for (const auto& f : waiting) {
            inject(f);
        }
    }

    auto restart(std::uint64_t id, bool power_loss) -> void {
        _members[id - 1].gateway.reset();  // before its node goes
        _members[id - 1].local.reset();
        _cluster.restart(id, power_loss ? std::optional<std::uint64_t>{_rng()} : std::nullopt);
        rebuild(id);
        _live[id - 1] = true;
    }

    auto start(std::uint64_t id) -> void {
        _cluster.nodes[id - 1] = _cluster.make_node(id);
        _cluster.nodes[id - 1]->start();
        rebuild(id);
        _live[id - 1] = true;
    }

    // Every link back, every fault gone, every member running. A member
    // whose store failed restarts on the same drive, now healthy: its
    // writes were refused, not torn, so its log replays from the leader.
    // (Replacing it with a rebuilt learner is task 10's region copy.)
    // Faults go before links come back: Raft runs on its own threads, so
    // an append arriving between the two would still meet the fault.
    auto heal_all() -> void {
        _expiring.clear();
        for (const auto id : _present) {
            set_file_faults(id, {});
            // The operator freed the log device: the member that failed on
            // it restarts below and replays from the leader.
            auto& log = *_cluster.members[id - 1].log;
            const std::lock_guard lock(log.mu);
            log.full = false;
        }
        heal_links();
        controller_back();
        for (const auto id : _present) {
            if (!_live[id - 1]) {
                start(id);
            }
        }
        restart_failed();
    }

    // Restart every member whose store has failed. quiesce() calls it on
    // each pass too: a write already in flight when the faults were
    // cleared can still fail the store a moment after heal_all looked.
    auto restart_failed() -> void {
        for (const auto id : _present) {
            if (_live[id - 1] && group(id) != nullptr && group(id)->failed()) {
                restart(id, false);
            }
        }
    }

    // ── setup and the end of a run ────────────────────────────────────────

    auto commit_layout() -> void {
        krg::node_t* l = nullptr;
        BOOST_REQUIRE(krg::wait_until([&] {
            step();
            l = _cluster.leader();
            return l != nullptr;
        }));
        kh::GroupCommand c;
        c.kind = kh::CommandKind::layout;
        c.payload = khold_test::frame(_layout);
        BOOST_REQUIRE(_cluster.submit(*l, kh::encode_command(c)));
        BOOST_REQUIRE(krg::wait_until([&] {
            step();
            for (const auto id : _present) {
                if (group(id) == nullptr || group(id)->layout_epoch() != _layout.epoch) {
                    return false;
                }
            }
            return true;
        }));
    }

    // Every member up and linked, one leader that has reconciled, both
    // data replicas applied to the leader's commit and nothing suspect.
    auto quiesce() -> void {
        const bool settled = krg::wait_until(
            [&] {
                step();
                restart_failed();
                if (_helm_due) {
                    _helm_due->second = clock_type::now();  // the helm catches up
                }
                if (_compute != Compute::attached) {
                    return false;
                }
                auto* l = _cluster.leader();
                if (l == nullptr || l->get_node_id() == krg::witness_id) {
                    return false;
                }
                const auto id = l->get_node_id();
                if (!_members[id - 1].local || !_members[id - 1].local->settled()) {
                    return false;
                }
                // Both data replicas hold the leader's whole log and have
                // applied all of it: comparing apply marks alone passed
                // while the leader still had uncommitted entries that the
                // other replica, slow to come back after a long partition
                // (Raft's retry backoff), had not received.
                // (The apply mark counts group commands only, so "nothing
                // pending" comes from the read gate over the whole column.)
                const auto other = other_data(id);
                if (!membership_done(*l)) {
                    return false;
                }
                const auto n = group(id)->geometry()->column_blocks();
                // Nothing pending, and nothing left under reconcile: a
                // range still gated there answers `repairing` for good.
                const auto idle = [&](std::uint64_t m) {
                    const auto gate = group(m)->read_gate(0, n);
                    return gate.wait_for_index == 0 && gate.status == proto::HoldV2Status::ok;
                };
                return group(id)->suspect().empty() && group(other)->suspect().empty() &&
                       group(krg::witness_id)->suspect().empty() &&
                       _cluster.log_tail(other) == _cluster.log_tail(id) &&
                       group(other)->apply_mark() == group(id)->apply_mark() && idle(id) &&
                       idle(other);
            },
            15s);
        BOOST_REQUIRE_MESSAGE(settled, "seed " << _p.seed
                                               << ": the group did not quiesce after healing"
                                               << diagnose_leader());
    }

    // One read of every block after the faults: lost acknowledged writes
    // show here, as reads that return something older.
    auto final_reads() -> void {
        for (std::uint64_t lba = 0; lba < _p.blocks; lba += unit_blocks) {
            for (std::uint64_t at = lba; at < lba + unit_blocks; at += 4) {
                auto& g = _guests_state.front();
                BOOST_REQUIRE(!g.busy);
                Op op;
                op.id = _next_op++;
                op.write = false;
                op.lba = at;
                op.blocks = 4;
                op.invoked = clock_type::now();
                g.busy = true;
                g.op = op.id;
                g.data.assign(std::size_t{4} * bs, std::byte{0});
                _ops[op.id] = std::move(op);
                send(0);
                drain(_p.op_deadline + 500ms);
                BOOST_REQUIRE_MESSAGE(
                    _ops.at(g.op).ok || (g.last_status == proto::HoldV2Status::io_error &&
                                         (touches_lost(at, 4) || _p.impaired)),
                    "seed " << _p.seed << ": the final read at " << at << " failed; last status "
                            << (g.last_status ? static_cast<int>(*g.last_status) : -1)
                            << ", target " << g.target << ", leader "
                            << (_cluster.leader() ? _cluster.leader()->get_node_id() : 0)
                            << (_cluster.leader() ? diagnose_leader() : std::string{}));
            }
        }
    }

    auto check() -> void {
        LinearizabilityChecker checker{[this](std::uint64_t lba) { return initial_writer(lba); }};
        for (const auto& [_, op] : _ops) {
            checker.add(op);
        }
        const auto bad = checker.check();
        BOOST_REQUIRE_MESSAGE(!bad, "seed " << _p.seed << ": " << bad.value_or(""));

        // The data replicas hold the same bytes, every block.
        const auto geo = group(_data[0])->geometry();
        BOOST_REQUIRE(geo.has_value());
        const auto n = geo->column_blocks();
        Bytes a(n * bs);
        Bytes b(n * bs);
        std::vector<std::uint32_t> ca(n);
        std::vector<std::uint32_t> cb(n);
        auto ra = group(_data[0])->read(0, a, ca);
        auto rb = group(_data[1])->read(0, b, cb);
        BOOST_REQUIRE(ra.has_value() && rb.has_value());
        // Only blocks rotted on every copy may read bad, on both alike; in
        // an impaired case also blocks khold recorded lost on both.
        const auto lost_a = group(_data[0])->lost(*ra);
        const auto lost_b = group(_data[1])->lost(*rb);
        const auto may_be_bad = [&](std::uint64_t blk) {
            return _lost_expected.contains(blk) ||
                   (_p.impaired && std::ranges::find(lost_a, blk) != lost_a.end() &&
                    std::ranges::find(lost_b, blk) != lost_b.end());
        };
        BOOST_CHECK_MESSAGE(*ra == *rb && std::ranges::all_of(*ra, may_be_bad),
                            "seed " << _p.seed << ": bad blocks");
        if (_p.impaired) {
            _out.impaired_lost = lost_a.size();
        }
        for (std::uint64_t blk = 0; blk < n; ++blk) {
            if (may_be_bad(blk)) {
                continue;
            }
            const auto x = std::span{a}.subspan(blk * bs, bs);
            const auto y = std::span{b}.subspan(blk * bs, bs);
            BOOST_CHECK_MESSAGE(std::ranges::equal(x, y), "seed " << _p.seed
                                                                  << ": replicas differ at block "
                                                                  << blk << diagnose(blk));
        }
    }

    [[nodiscard]] auto diagnose_leader() -> std::string {
        std::ostringstream os;
        for (const auto id : _present) {
            auto* n = node(id);
            if (n == nullptr) {
                continue;
            }
            const auto& m = _members[id - 1];
            os << "\n  member " << id << ": term " << n->get_current_term()
               << (n->is_leader() ? " leader" : "") << (n->holds_read_lease() ? " lease" : "")
               << ", settled " << (m.local && m.local->settled()) << ", in flight "
               << (m.gateway ? m.gateway->in_flight() : 0) << ", queued "
               << (m.gateway ? m.gateway->queued() : 0) << ", log tail "
               << _cluster.log_tail(id).first << " (node " << n->log_bounds().last_log_index
               << ", snapshot " << n->log_bounds().snapshot_index << ")";
            if (auto* g = group(id); g != nullptr) {
                os << ", apply mark " << g->apply_mark() << ", suspect ranges "
                   << g->suspect().size() << (g->failed() ? ", store failed" : "")
                   << (n->campaign_suppressed() ? ", campaign suppressed" : "");
                // A member that restarted and has no layout yet has no
                // geometry: reading through the empty optional divided by
                // a zero stripe unit and took the whole run down with
                // SIGFPE instead of printing this diagnosis.
                if (const auto geo = g->geometry(); !g->is_witness() && geo) {
                    const auto n_blocks = geo->column_blocks();
                    os << ", read gate waits for " << g->read_gate(0, n_blocks).wait_for_index;
                } else if (!g->is_witness()) {
                    os << ", no layout yet";
                }
                for (const auto& r : g->suspect()) {
                    os << " [" << r.lba << "+" << r.blocks << "]";
                }
            }
        }
        os << "\n  faults:";
        for (const auto& f : _fault_log) {
            os << " [" << f << "]";
        }
        return os.str();
    }

    // Everything that explains a column block: each member's store copy,
    // apply mark, log tail and the log entries that touch it, and the
    // faults of the run. Only built for a failure.
    auto diagnose(std::uint64_t blk) -> std::string {
        const auto geo = group(_data[0])->geometry();
        const auto vol = geo->to_volume(blk);
        std::ostringstream os;
        os << " (volume block " << vol << ")";
        for (const auto id : _present) {
            auto* g = group(id);
            if (g == nullptr) {
                continue;
            }
            const auto tail = _cluster.log_tail(id);
            os << "\n  member " << id << ": apply mark " << g->apply_mark() << ", log tail "
               << tail.first << "@" << tail.second;
            if (!g->is_witness()) {
                Bytes block(bs);
                std::vector<std::uint32_t> crc(1);
                auto r = g->read(blk, block, crc);
                const auto w = writer_of(block, vol);
                os << ", store holds op " << (w ? std::to_string(*w) : "?") << " crc " << crc[0]
                   << (r && !r->empty() ? " (bad)" : "");
            }
            auto& log = *_cluster.members[id - 1].log;
            const std::lock_guard lock(log.mu);
            const auto last = log.state.get_last_log_index();
            for (auto i = krg::seed_index + 1; i <= last; ++i) {
                auto e = log.state.get_log_entry(i);
                if (!e || e->type() != kythira::entry_type::normal) {
                    continue;
                }
                auto c = kh::decode_command(e->command(), bs);
                if (!c || !c->touches_blocks() || blk < c->lba || blk >= c->lba + c->blocks) {
                    continue;
                }
                const auto at = blk - c->lba;
                os << "\n    " << i << "@" << e->term() << " kind " << static_cast<int>(c->kind)
                   << " flags " << c->flags;
                if (at < c->crcs.size()) {
                    os << " crc " << c->crcs[at];
                }
                if (!c->is_descriptor() && c->carries_blocks() &&
                    c->payload.size() >= (at + 1) * bs) {
                    const auto w = writer_of(std::span{c->payload}.subspan(at * bs, bs), vol);
                    os << " op " << (w ? std::to_string(*w) : "?");
                }
            }
        }
        os << "\n  faults:";
        for (const auto& f : _fault_log) {
            os << " [" << f << "]";
        }
        return os.str();
    }

    std::shared_ptr<Inbox> _inbox{std::make_shared<Inbox>()};
    std::deque<
        std::tuple<clock_type::time_point, std::uint64_t, std::function<void(kh::SourceChunk)>>>
        _source_due;
    Params _p;
    std::mt19937_64 _rng;
    krg::cluster _cluster;
    proto::VolumeLayout _layout;
    std::array<Member, krg::max_members> _members{};
    std::set<std::uint64_t> _leader_terms;
    std::vector<std::string> _fault_log;
    std::array<std::vector<kh::MemFault>, krg::max_members> _file_faults{};
    std::deque<std::pair<clock_type::time_point, std::uint64_t>> _expiring;
    clock_type::time_point _t0{};
    std::array<bool, krg::max_members> _live{};
    std::array<bool, krg::max_members + 1> _initiator_link{};  // the last: the gateway node
    // Members with a node (the spare joins on a `replace`), the layout's
    // data members now, and members the layout moved away from that stop
    // once the group's configuration no longer holds them.
    std::vector<std::uint64_t> _present{1, 2, 3};
    std::vector<std::uint64_t> _data{1, 2};
    std::vector<std::uint64_t> _retiring;
    std::vector<std::uint64_t> _ever_data{1, 2};
    bool _layout_due{false};
    clock_type::time_point _layout_retry{};
    std::set<std::pair<std::uint64_t, std::uint64_t>> _cut;
    std::vector<Guest> _guests_state;
    std::map<std::uint64_t, Op> _ops;
    std::map<std::uint64_t, std::size_t> _op_guest;
    std::map<std::uint64_t, std::size_t> _block_ops;  // workload ops per volume block
    std::uint64_t _next_op{1};
    std::uint64_t _attempts{0};
    std::uint64_t _last_aimed{0};
    // The guests' compute server: its attachment, and the layout epoch its
    // helm has delivered.
    enum class Compute : std::uint8_t {
        attached,
        detaching,  // the fence is going out; guests are gone
    };
    static constexpr std::uint64_t replacement_compute = 5;
    Compute _compute{Compute::attached};
    proto::VolumeAttachment _att{khold_test::attachment_id, khold_test::attachment_server,
                                 khold_test::generation, proto::AttachMode::rw};
    std::uint64_t _helm_epoch{layout_epoch};
    std::optional<std::pair<std::uint64_t, clock_type::time_point>> _helm_due;
    std::optional<std::uint64_t> _helm_pending;  // sent to members, not yet committed
    bool _controller_down{false};
    std::set<std::uint64_t> _controller_cut;
    std::vector<Fault> _deferred;             // controller actions waiting for it
    std::map<std::uint64_t, bool> _split_at;  // layout epoch -> names the gateway node
    std::unique_ptr<kh::Gateway> _gw;
    std::shared_ptr<kh::ForwardGroup> _gw_group;
    std::uint64_t _gw_incarnation{1};
    std::vector<std::pair<std::unique_ptr<kh::Gateway>, std::shared_ptr<kh::ForwardGroup>>>
        _gw_dead;
    std::shared_ptr<kh::RouteCache> _routes{std::make_shared<kh::RouteCache>()};
    std::shared_ptr<kh::ForwardStats> _forward_stats{std::make_shared<kh::ForwardStats>()};
    // The gateway's sessions on members: (member, incarnation, session),
    // closed once a few hundred have piled up.
    std::vector<std::tuple<std::uint64_t, std::uint64_t, kh::Gateway::SessionId>> _gw_sessions;
    std::uint64_t _fence_epoch{0};
    std::set<std::uint64_t> _late;  // the dead compute server's late writes
    std::array<kh::ScrubScheduler, krg::max_members> _scrub{};
    std::set<std::uint64_t> _acked_blocks;  // blocks some acknowledged write covers
    std::set<std::uint64_t> _rotted;        // blocks bit_rot changed somewhere
    // ... on every data replica, with when it rotted
    std::map<std::uint64_t, clock_type::time_point> _lost_expected;
    Outcome _out;
};

}  // namespace khold_sim
