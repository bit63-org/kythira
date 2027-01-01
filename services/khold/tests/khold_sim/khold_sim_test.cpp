// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_sim (.kiro/specs/khold-block-service/ task 8, Requirements 20.1
// and 20.2): seeded runs of one stripe group under a reference initiator
// and random faults, and the named failure cases of design "Failure cases"
// that this stage of khold can run. Every run checks per-block
// linearizability (Wing-Gong), no lost acknowledged write (the final reads
// are part of the history), that no two members hold read leases at once,
// and that the data replicas converge once healed.
//
// KYTHIRA_KHOLD_SIM_SEEDS sets how many random seeds run (default 200,
// about 2 s each); KYTHIRA_KHOLD_SIM_FIRST_SEED where they start, to repeat
// one. See khold_sim.hpp for what is simulated and what is not yet.
#define BOOST_TEST_MODULE khold_sim_test
#include <boost/test/unit_test.hpp>

#include "khold_sim.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("khold_sim_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

using namespace khold_sim;
using K = Fault::Kind;
using S = proto::HoldV2Status;

namespace {

auto env_number(const char* name) -> std::optional<std::uint64_t> {
    const char* v = std::getenv(name);  // NOLINT(concurrency-mt-unsafe): read before threads
    if (v == nullptr || *v == '\0') {
        return std::nullopt;
    }
    return std::stoull(v);
}

constexpr std::uint64_t default_seeds = 200;
constexpr std::uint64_t first_named_seed = 1'000'000;

auto quiet(std::uint64_t seed) -> Params {
    Params p;
    p.seed = seed;
    p.fault_every = std::nullopt;
    p.workload = 1500ms;
    return p;
}

// The current leader's id, read from a fresh world before the schedule
// runs: the named cases aim at whoever leads when they fire, so they name
// node 0 and let the world pick (see `aim`).
constexpr std::uint64_t leader = 0;

auto at(std::chrono::milliseconds t, Fault f) -> std::pair<clock_type::duration, Fault> {
    return {t, f};
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_quiet_run_is_linearizable, *boost::unit_test::timeout(120)) {
    World w{quiet(first_named_seed)};
    const auto out = w.run();
    BOOST_TEST_MESSAGE("quiet: " << out.ops << " ops, " << out.acked_writes << " writes acked");
    BOOST_CHECK_GT(out.acked_writes, 20U);
    BOOST_CHECK_GT(out.ok_reads, 10U);
    // Every read took a read barrier, which copies no group state under
    // the node's mutex; a quiet run takes no snapshot either.
    std::size_t copies = 0;
    for (const auto& m : w.cluster().members) {
        copies += m.state_copies->load();
    }
    BOOST_CHECK_EQUAL(copies, 0U);
}

// Design "Failure cases", the rows this stage of khold can run.

BOOST_AUTO_TEST_CASE(leader_crash, *boost::unit_test::timeout(120)) {
    for (const bool power_loss : {false, true}) {
        auto p = quiet(first_named_seed + 1 + static_cast<std::uint64_t>(power_loss));
        p.schedule = {at(400ms, {.kind = K::crash, .node = leader, .power_loss = power_loss})};
        World w{p};
        const auto out = w.run();
        BOOST_CHECK_GE(out.elections, 2U);
    }
}

BOOST_AUTO_TEST_CASE(follower_crash, *boost::unit_test::timeout(120)) {
    auto p = quiet(first_named_seed + 3);
    p.schedule = {at(300ms, {.kind = K::stop, .node = 2, .power_loss = true}),
                  at(900ms, {.kind = K::start, .node = 2})};
    World w{p};
    (void)w.run();
}

BOOST_AUTO_TEST_CASE(witness_crash, *boost::unit_test::timeout(120)) {
    auto p = quiet(first_named_seed + 4);
    p.schedule = {at(300ms, {.kind = K::stop, .node = krg::witness_id}),
                  at(1000ms, {.kind = K::start, .node = krg::witness_id})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.acked_writes, 10U);  // writes go on without the witness
}

BOOST_AUTO_TEST_CASE(all_crash, *boost::unit_test::timeout(180)) {
    auto p = quiet(first_named_seed + 5);
    p.schedule = {at(500ms, {.kind = K::stop, .node = 1, .power_loss = true}),
                  at(500ms, {.kind = K::stop, .node = 2, .power_loss = true}),
                  at(500ms, {.kind = K::stop, .node = 3, .power_loss = true}),
                  at(800ms, {.kind = K::start, .node = 1}),
                  at(800ms, {.kind = K::start, .node = 2}),
                  at(800ms, {.kind = K::start, .node = 3})};
    World w{p};
    (void)w.run();
}

BOOST_AUTO_TEST_CASE(asymmetric_leader_cut, *boost::unit_test::timeout(120)) {
    // The leader still reaches the initiator and hears its followers, but
    // what it sends them is lost: it must stop serving reads at lease end
    // and the others elect a new leader.
    auto p = quiet(first_named_seed + 6);
    p.schedule = {at(400ms, {.kind = K::cut_one_way, .node = leader, .other = 0})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.elections, 2U);
}

BOOST_AUTO_TEST_CASE(no_up_to_date_replica, *boost::unit_test::timeout(180)) {
    // The follower is cut off and falls behind (recorded lagging), then
    // the leader stops: only the lagging replica and the witness remain,
    // and the witness, holding entries the lagging replica lacks, refuses
    // it. The group suspends I/O until the leader returns, and loses
    // nothing.
    auto p = quiet(first_named_seed + 7);
    p.schedule = {at(200ms, {.kind = K::isolate, .node = 2}), at(700ms, {.kind = K::heal}),
                  at(700ms, {.kind = K::stop, .node = leader, .power_loss = false}),
                  at(1200ms, {.kind = K::start, .node = leader})};
    World w{p};
    (void)w.run();
}

BOOST_AUTO_TEST_CASE(follower_rebuilt_from_a_snapshot, *boost::unit_test::timeout(180)) {
    // With compaction on, a follower cut off long enough comes back to a
    // leader whose log no longer holds what it missed: it installs a
    // snapshot, marks the regions written since its own applied index,
    // and the leader rebuilds them a chunk at a time.
    auto p = quiet(first_named_seed + 8);
    p.snapshot_threshold = 64 * 1024;
    p.schedule = {at(200ms, {.kind = K::isolate, .node = 2}), at(900ms, {.kind = K::heal})};
    World w{p};
    (void)w.run();
    BOOST_CHECK_GT(w.snapshot_index(2), krg::seed_index);
}

BOOST_AUTO_TEST_CASE(leader_crash_while_a_follower_is_rebuilt, *boost::unit_test::timeout(300)) {
    // The khold Module's co-located container scenario (each node killed
    // and started in turn) on main 12-29: the follower comes back, installs
    // the leader's snapshot and holds the whole log at once, but its column
    // is still being rebuilt when the leader stops a few milliseconds
    // later. Elected then (the witness vouches for it, and its log is as
    // long as anyone's), it would need the old leader's copy of what it
    // missed, and once that leader is back its own unfinished writes
    // there are truncated to suspect: blocks recorded lost, reads failing
    // with io_error. A member being rebuilt holds its campaigns instead,
    // so the group waits for the old leader, and loses nothing.
    for (const int after : {3, 6, 9, 12}) {
        BOOST_TEST_CONTEXT("leader stopped " << after << " ms after the follower started") {
            auto p = quiet(first_named_seed + 40 + static_cast<std::uint64_t>(after));
            p.workload = 1350ms;
            p.snapshot_threshold = 40;
            const auto back = 450ms;
            p.schedule = {
                at(150ms, {.kind = K::stop, .node = data_follower}),
                at(back, {.kind = K::start, .node = last_hit}),
                at(back + std::chrono::milliseconds{after}, {.kind = K::stop, .node = leader}),
                at(600ms, {.kind = K::start, .node = last_hit})};
            World w{p};
            const auto out = w.run();
            BOOST_CHECK_EQUAL(out.io_errors, 0U);
        }
    }
}

// Task 10: disk failures (design "Failure cases"; Requirements 9.3, 9.4).

BOOST_AUTO_TEST_CASE(leader_eio_write, *boost::unit_test::timeout(120)) {
    // The leader's data file refuses writes: its store fails, it reports
    // media_error, hands leadership to the other data replica and never
    // leads again; the guests see a pause, never an error.
    auto p = quiet(first_named_seed + 8);
    p.schedule = {at(400ms, {.kind = K::eio_write, .node = leader})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.media_errors, 1U);
    BOOST_CHECK_GE(out.elections, 2U);
}

BOOST_AUTO_TEST_CASE(leader_eio_read, *boost::unit_test::timeout(120)) {
    // The leader's data file refuses reads for a while: each bad block
    // becomes suspect, the read answers repairing, the leader copies the
    // block from the follower, and the guest's retry is served.
    auto p = quiet(first_named_seed + 9);
    p.write_ratio = 0.3;  // mostly reads, so they meet the bad blocks
    p.schedule = {at(500ms, {.kind = K::eio_read, .node = leader})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.repairing, 0U);
    BOOST_CHECK_EQUAL(out.media_errors, 0U);  // a read error alone fails nothing
}

BOOST_AUTO_TEST_CASE(leader_eio_read_around_a_crash, *boost::unit_test::timeout(120)) {
    // Random seed 50's faults: the leader's reads fail before and after
    // it crashes and leads again, the last time near the end of the
    // workload. A reconcile round that cannot finish (its peer copy not
    // ready, a command that missed its deadline) leaves its ranges gated;
    // the next turn must run another round even though an earlier round
    // of the same term had settled everything, or those ranges answer
    // `repairing` after every suspect block is mended. Under CPU load the
    // replay failed about one run in fifty before the fix.
    auto p = quiet(first_named_seed + 32);
    p.workload = 2000ms;
    p.schedule = {at(36ms, {.kind = K::eio_read, .node = leader}),
                  at(261ms, {.kind = K::slow_disk, .node = data_follower}),
                  at(582ms, {.kind = K::isolate, .node = leader}),
                  at(733ms, {.kind = K::crash, .node = last_hit}),
                  at(1062ms, {.kind = K::eio_read, .node = leader}),
                  at(1277ms, {.kind = K::heal}),
                  at(1840ms, {.kind = K::eio_read, .node = leader})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.repairing, 0U);
}

BOOST_AUTO_TEST_CASE(two_leaders_cut_off_in_turn, *boost::unit_test::timeout(180)) {
    // Random seed 136's faults, an impaired case: the first leader is cut
    // off and crashes, so its in-place writes are truncated, and before the
    // second leader has rewritten them it is cut off in turn, writing in
    // place over the only good copy, which the next leader truncates too.
    // No copy can be vouched for there: after `unrepairable_after` the
    // leader records those blocks lost and reports checksum_unrepairable,
    // reads of them fail with io_error, and the group quiesces instead of
    // answering `repairing` for good.
    auto p = quiet(first_named_seed + 33);
    p.impaired = true;
    p.schedule = {at(125ms, {.kind = K::lossy, .node = 3, .other = 1}),
                  at(155ms, {.kind = K::heal}),
                  at(266ms, {.kind = K::isolate, .node = 1}),
                  at(499ms, {.kind = K::split, .node = 3}),
                  at(569ms, {.kind = K::eio_read, .node = 1}),
                  at(913ms, {.kind = K::crash, .node = 1}),
                  at(1118ms, {.kind = K::isolate, .node = 2}),
                  at(1133ms, {.kind = K::crash, .node = 3, .power_loss = true}),
                  at(1208ms, {.kind = K::eio_read, .node = 2}),
                  at(1264ms, {.kind = K::heal}),
                  at(1483ms, {.kind = K::isolate, .node = 2})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.acked_writes, 20U);
    BOOST_TEST_MESSAGE("two_leaders_cut_off_in_turn: " << out.impaired_lost << " blocks lost, "
                                                       << out.unrepairable
                                                       << " unrepairable reports");
}

BOOST_AUTO_TEST_CASE(follower_eio, *boost::unit_test::timeout(120)) {
    // The data follower's store fails: it stops acknowledging, the leader
    // records it lagging after the member deadline, and writes go on.
    auto p = quiet(first_named_seed + 10);
    p.schedule = {at(300ms, {.kind = K::eio_write, .node = data_follower})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.media_errors, 1U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

// Task 10: a full Raft log device (design "Failure cases", log_full): the
// log engine refuses the write, and the replica fails as if its store had.

BOOST_AUTO_TEST_CASE(log_full_on_the_leader, *boost::unit_test::timeout(120)) {
    // The leader's log device fills: its next append fails, it reports
    // media_error, hands leadership to the other data replica and never
    // leads again; the guests see a pause, never an error.
    auto p = quiet(first_named_seed + 60);
    p.schedule = {at(400ms, {.kind = K::log_full, .node = leader})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.media_errors, 1U);
    BOOST_CHECK_GE(out.elections, 2U);
    BOOST_CHECK_EQUAL(out.io_errors, 0U);
}

BOOST_AUTO_TEST_CASE(log_full_on_the_data_follower, *boost::unit_test::timeout(120)) {
    // The data follower's log device fills: it stops acknowledging, reports
    // media_error, the leader records it lagging, and writes go on.
    auto p = quiet(first_named_seed + 61);
    p.schedule = {at(300ms, {.kind = K::log_full, .node = data_follower})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.media_errors, 1U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
    BOOST_CHECK_EQUAL(out.io_errors, 0U);
}

BOOST_AUTO_TEST_CASE(log_full_on_the_witness, *boost::unit_test::timeout(120)) {
    // The witness's log device fills: it reports media_error and stops
    // acknowledging; both data replicas still commit every write.
    auto p = quiet(first_named_seed + 62);
    p.schedule = {at(300ms, {.kind = K::log_full, .node = krg::witness_id})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.media_errors, 1U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
    BOOST_CHECK_EQUAL(out.io_errors, 0U);
}

// Task 10: moves and replacements (design "Failure cases": follower
// replaced, whole drive and whole server lost; Requirement 10.1). The
// controller's part is the layout change; the group does the rest.

BOOST_AUTO_TEST_CASE(follower_replaced, *boost::unit_test::timeout(180)) {
    // The data follower moves to the spare while writes run: the spare
    // joins as a learner, is rebuilt, promoted, and the old one removed.
    auto p = quiet(first_named_seed + 14);
    p.schedule = {at(300ms, {.kind = K::replace, .node = data_follower})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK(std::ranges::find(out.data, krg::spare_id) != out.data.end());
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(leader_moved, *boost::unit_test::timeout(180)) {
    // The leader's replica moves: it hands leadership to the other data
    // member before the configuration drops it, so the move needs no
    // election timeout.
    auto p = quiet(first_named_seed + 15);
    p.schedule = {at(300ms, {.kind = K::replace, .node = leader})};
    World w{p};
    const auto out = w.run();
    BOOST_REQUIRE(!out.fault_nodes.empty());
    BOOST_CHECK(std::ranges::find(out.data, out.fault_nodes.front()) == out.data.end());
    BOOST_CHECK_GE(out.leaders.size(), 2U);
}

BOOST_AUTO_TEST_CASE(drive_loss, *boost::unit_test::timeout(180)) {
    // The data follower's drive fails for good; the controller moves its
    // replica to the spare, rebuilt from the leader.
    auto p = quiet(first_named_seed + 16);
    p.schedule = {at(300ms, {.kind = K::eio_write, .node = data_follower}),
                  at(600ms, {.kind = K::replace, .node = last_hit})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.media_errors, 1U);
    BOOST_CHECK(std::ranges::find(out.data, krg::spare_id) != out.data.end());
}

BOOST_AUTO_TEST_CASE(server_loss, *boost::unit_test::timeout(180)) {
    // The leader's server goes dark with its unsynced writes; the others
    // elect, and the controller declares it lost and replaces it.
    auto p = quiet(first_named_seed + 17);
    p.schedule = {at(300ms, {.kind = K::stop, .node = leader, .power_loss = true}),
                  at(800ms, {.kind = K::replace, .node = last_hit})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK(std::ranges::find(out.data, krg::spare_id) != out.data.end());
    BOOST_CHECK_GE(out.leaders.size(), 2U);
}

BOOST_AUTO_TEST_CASE(follower_returns, *boost::unit_test::timeout(120)) {
    // The data follower is down while writes run far past the payload
    // window: it comes back, catches up by region copy, and converges.
    auto p = quiet(first_named_seed + 13);
    p.workload = 2500ms;
    p.window_limit = 16 * 1024;
    p.schedule = {at(200ms, {.kind = K::stop, .node = data_follower}),
                  at(1400ms, {.kind = K::start, .node = data_follower})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(slow_disk_follower, *boost::unit_test::timeout(120)) {
    // The data follower's fsyncs crawl: the leader judges it slow, holds it
    // lagging so writes stop waiting for it, and reports fail_slow.
    auto p = quiet(first_named_seed + 11);
    p.workload = 2500ms;
    p.schedule = {at(200ms, {.kind = K::slow_disk, .node = data_follower})};
    World w{p};
    const auto out = w.run();
    BOOST_REQUIRE_EQUAL(out.fault_nodes.size(), 1U);
    BOOST_CHECK(std::ranges::find(out.fail_slow, out.fault_nodes[0]) != out.fail_slow.end());
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(slow_disk_leader, *boost::unit_test::timeout(120)) {
    // The leader's own fsyncs crawl: it judges itself slow, reports
    // fail_slow and hands leadership to the other data member.
    auto p = quiet(first_named_seed + 12);
    p.workload = 2500ms;
    p.schedule = {at(200ms, {.kind = K::slow_disk, .node = leader})};
    World w{p};
    const auto out = w.run();
    BOOST_REQUIRE_EQUAL(out.fault_nodes.size(), 1U);
    const auto slowed = out.fault_nodes[0];
    BOOST_CHECK(std::ranges::find(out.fail_slow, slowed) != out.fail_slow.end());
    const auto other = slowed == 1 ? std::uint64_t{2} : std::uint64_t{1};
    BOOST_CHECK(std::ranges::find(out.leaders, other) != out.leaders.end());
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

// Task 11: what the controller's layouts do to the data path (design
// "Failure cases": initiator holds an old layout, compute server dies,
// drive full under overcommit). The controller's own decisions are
// khold_controller_test's.

BOOST_AUTO_TEST_CASE(stale_layout, *boost::unit_test::timeout(120)) {
    // Two layout changes reach the guests' helm 300 ms after the members:
    // meanwhile every request carries the older epoch, is answered
    // stale_epoch, and is resent once the helm delivers.
    auto p = quiet(first_named_seed + 18);
    p.helm_delay = 300ms;
    p.schedule = {at(300ms, {.kind = K::layout_bump}), at(900ms, {.kind = K::layout_bump})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.stale_epochs, 0U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(compute_loss_fenced, *boost::unit_test::timeout(120)) {
    // The compute server dies; the controller's layout retires its
    // generation; once every member applied it, the dead server's late
    // writes reach the leader and are refused (fenced when they carry the
    // new epoch, stale_epoch when the old), and never show in any read. A
    // new compute server attaches with the next generation.
    auto p = quiet(first_named_seed + 19);
    p.schedule = {at(400ms, {.kind = K::compute_loss})};
    World w{p};
    const auto out = w.run();
    BOOST_REQUIRE(!out.late_answers.empty());
    for (const auto s : out.late_answers) {
        BOOST_CHECK(s == proto::HoldV2Status::fenced || s == proto::HoldV2Status::stale_epoch);
    }
    BOOST_CHECK(std::ranges::find(out.late_answers, proto::HoldV2Status::fenced) !=
                out.late_answers.end());
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(overcommit_full, *boost::unit_test::timeout(180)) {
    // The leader's drive fills (an overcommitted pool): writes that need
    // new space fail with no_space and only they do; rewrites of written
    // blocks go on. The controller then moves that replica to the spare
    // and writes to new blocks succeed again.
    auto p = quiet(first_named_seed + 20);
    p.blocks = 256;  // the whole column: room to keep finding unwritten blocks
    p.workload = 2500ms;
    p.schedule = {at(150ms, {.kind = K::drive_full, .node = leader}),
                  at(1200ms, {.kind = K::replace, .node = last_hit})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.no_space, 0U);
    BOOST_REQUIRE(!out.fault_nodes.empty());
    BOOST_CHECK(std::ranges::find(out.data, out.fault_nodes.front()) == out.data.end());
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

// Task 12: latent bad blocks (design "Failure cases": latent bad block;
// Requirement 8.4).

BOOST_AUTO_TEST_CASE(bit_rot, *boost::unit_test::timeout(120)) {
    // Blocks rot under their CRCs on the leader and on the follower while
    // reads and writes run, scrubbing on: reads that meet rot on the leader
    // answer repairing and are served once the block is copied back from
    // the follower; the follower's rot is found by its scrub and rewritten
    // from the leader. Nothing bad is ever returned (every read's CRC is
    // checked), and the replicas end identical.
    auto p = quiet(first_named_seed + 21);
    p.scrub = true;
    p.workload = 2000ms;
    p.schedule = {at(400ms, {.kind = K::bit_rot, .node = leader}),
                  at(500ms, {.kind = K::bit_rot, .node = leader}),
                  at(700ms, {.kind = K::bit_rot, .node = data_follower}),
                  at(800ms, {.kind = K::bit_rot, .node = data_follower})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.scrub_found, 0U);
    BOOST_CHECK_EQUAL(out.unrepairable, 0U);
    BOOST_CHECK_EQUAL(out.io_errors, 0U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(scrub_mends, *boost::unit_test::timeout(120)) {
    // Rot on the follower alone, where no read ever goes: only scrub
    // finds it; the run fails its replica comparison if it does not.
    auto p = quiet(first_named_seed + 22);
    p.scrub = true;
    p.write_ratio = 0.9;
    p.schedule = {at(600ms, {.kind = K::bit_rot, .node = data_follower}),
                  at(650ms, {.kind = K::bit_rot, .node = data_follower}),
                  at(700ms, {.kind = K::bit_rot, .node = data_follower})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.scrub_found, 1U);
    BOOST_CHECK_EQUAL(out.io_errors, 0U);
}

BOOST_AUTO_TEST_CASE(checksum_unrepairable, *boost::unit_test::timeout(120)) {
    // The same block rots on both data replicas: after the wait, the
    // leader records it lost on every member and reports
    // checksum_unrepairable; reads of it fail with io_error (that read
    // only, and the final reads tolerate it there alone).
    auto p = quiet(first_named_seed + 23);
    p.scrub = true;
    p.workload = 2000ms;
    p.write_ratio = 0.3;
    p.schedule = {at(500ms, {.kind = K::bit_rot, .everywhere = true})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GE(out.unrepairable, 1U);
    BOOST_CHECK_GE(out.io_errors, 1U);
}

// Task 15: the volume moves between layouts under load. Split adds a
// gateway-only node (5) that forwards every part to the leader;
// colocate drops it again. Guests follow the helm's newest layout and
// resend what went unanswered on the old path.

BOOST_AUTO_TEST_CASE(layout_colocated_to_split_and_back, *boost::unit_test::timeout(180)) {
    auto p = quiet(first_named_seed + 24);
    p.helm_delay = 50ms;
    p.workload = 1600ms;
    p.schedule = {at(300ms, {.kind = K::split}), at(1000ms, {.kind = K::colocate})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.via_gateway, 10U);
    BOOST_CHECK_GT(out.forwarded, 0U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(layout_split_reversed_midway, *boost::unit_test::timeout(180)) {
    // The controller reverses the move before the guests' helm delivered
    // the split: the run ends co-located with nothing lost.
    auto p = quiet(first_named_seed + 25);
    p.helm_delay = 100ms;
    p.schedule = {at(300ms, {.kind = K::split}), at(330ms, {.kind = K::colocate})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(layout_split_with_node_kills, *boost::unit_test::timeout(180)) {
    // One node per layer dies while split: the gateway node, then the
    // leader; forwards re-route to the new leader and guests reopen
    // their sessions on the restarted gateway.
    auto p = quiet(first_named_seed + 26);
    p.helm_delay = 50ms;
    p.workload = 2000ms;
    p.schedule = {at(200ms, {.kind = K::split}), at(600ms, {.kind = K::crash, .node = gateway_id}),
                  at(1100ms, {.kind = K::crash}), at(1700ms, {.kind = K::colocate})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.via_gateway, 10U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

// Task 15, data role both ways: a replica moves to the spare and back to
// the server it left, which rejoins with a wiped drive (learner, rebuild,
// promotion, removal of the spare). In one group, evacuating a server is
// this move; the controller's drain is khold_controller_test's.

BOOST_AUTO_TEST_CASE(follower_moved_there_and_back, *boost::unit_test::timeout(240)) {
    auto p = quiet(first_named_seed + 27);
    p.workload = 2500ms;
    p.schedule = {at(300ms, {.kind = K::replace, .node = data_follower}),
                  at(1500ms, {.kind = K::move_back})};
    World w{p};
    const auto out = w.run();
    BOOST_REQUIRE(!out.fault_nodes.empty());
    BOOST_CHECK(std::ranges::find(out.data, krg::spare_id) == out.data.end());
    BOOST_CHECK(std::ranges::find(out.data, out.fault_nodes.front()) != out.data.end());
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(leader_moved_there_and_back, *boost::unit_test::timeout(240)) {
    auto p = quiet(first_named_seed + 28);
    p.workload = 2500ms;
    p.schedule = {at(300ms, {.kind = K::replace, .node = leader}),
                  at(1500ms, {.kind = K::move_back})};
    World w{p};
    const auto out = w.run();
    BOOST_REQUIRE(!out.fault_nodes.empty());
    BOOST_CHECK(std::ranges::find(out.data, krg::spare_id) == out.data.end());
    BOOST_CHECK(std::ranges::find(out.data, out.fault_nodes.front()) != out.data.end());
    BOOST_CHECK_GE(out.leaders.size(), 2U);
}

// Design "Failure cases", controller_outage: the controller is down while
// the leader and then the data follower crash. Failover and I/O go on;
// the controller's own actions (a replacement, a QoS change) wait and run
// once it is back.
BOOST_AUTO_TEST_CASE(controller_outage, *boost::unit_test::timeout(180)) {
    auto p = quiet(first_named_seed + 29);
    p.workload = 2000ms;
    p.schedule = {at(150ms, {.kind = K::controller_down}),
                  at(250ms, {.kind = K::crash, .node = leader}),
                  at(450ms, {.kind = K::replace, .node = data_follower}),
                  at(550ms, {.kind = K::layout_bump}),
                  at(800ms, {.kind = K::crash, .node = data_follower}),
                  at(1200ms, {.kind = K::heal})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_EQUAL(out.deferred_actions, 2U);
    BOOST_CHECK_GT(out.ops_without_controller, 20U);
    BOOST_CHECK_GE(out.leaders.size(), 2U);
    // The replacement ran once the controller was back: the spare holds
    // a data replica, and every layout committed after the outage.
    BOOST_CHECK(std::ranges::find(out.data, krg::spare_id) != out.data.end());
    BOOST_REQUIRE(!out.layout_commits.empty());
    for (const auto& [epoch, ms] : out.layout_commits) {
        BOOST_CHECK_GE(ms, 1200);
    }
}

// Design "Failure cases", controller_link_cut: the leader is cut off from
// the controller only. A layout change reaches the followers but not the
// one member that could propose it, so it waits; the guests are not told
// (members first), so nothing stalls; once the link heals it commits.
BOOST_AUTO_TEST_CASE(controller_link_cut, *boost::unit_test::timeout(180)) {
    auto p = quiet(first_named_seed + 30);
    p.schedule = {at(150ms, {.kind = K::controller_cut, .node = leader}),
                  at(250ms, {.kind = K::layout_bump}), at(900ms, {.kind = K::heal})};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.ops_without_controller, 20U);
    BOOST_REQUIRE_EQUAL(out.layout_commits.size(), 1U);
    BOOST_CHECK_GE(out.layout_commits[0].second, 900);
}

// ... and when the cut leader goes down, the new leader (which the
// controller reaches) commits the layout without waiting for the link.
// The old leader stays down until the link heals: restarted at once (a
// crash), it may win the next election again, still cut off, and then
// rightly waits for the link like the case above. The link heals a full
// second after the layout could commit: a new leader takes an election
// or more (pre-vote rounds a follower that heard the old leader within its
// election timeout refuses, measured up to ~800 ms here) and then the
// member deadline (200 ms) before the down member stops holding commits.
BOOST_AUTO_TEST_CASE(controller_link_cut_leader_crash, *boost::unit_test::timeout(180)) {
    auto p = quiet(first_named_seed + 31);
    p.workload = 3000ms;
    p.schedule = {at(150ms, {.kind = K::controller_cut, .node = leader}),
                  at(250ms, {.kind = K::layout_bump}),
                  at(450ms, {.kind = K::stop, .node = last_hit}),
                  at(2500ms, {.kind = K::start, .node = last_hit}), at(2500ms, {.kind = K::heal})};
    World w{p};
    const auto out = w.run();
    BOOST_REQUIRE_EQUAL(out.layout_commits.size(), 1U);
    BOOST_CHECK_LT(out.layout_commits[0].second, 2500);
    BOOST_CHECK_GE(out.leaders.size(), 2U);
}

// Task 28c: a volume made from a snapshot. Every block reads as the
// source's until a guest writes it; reads of chunks not yet in wait for
// the leader to fetch them, and the walker fills in the rest.

BOOST_AUTO_TEST_CASE(restore_under_load, *boost::unit_test::timeout(120)) {
    auto p = quiet(first_named_seed + 34);
    p.sourced = true;
    p.write_ratio = 0.3;  // most of the volume stays the source's
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.ok_reads, 10U);
    BOOST_CHECK_GT(out.source_fetches, 0U);
    BOOST_CHECK_GT(out.hydrated_holes, 0U);
}

BOOST_AUTO_TEST_CASE(restore_leader_lost_mid_fetch, *boost::unit_test::timeout(180)) {
    for (const bool power_loss : {false, true}) {
        auto p = quiet(first_named_seed + 35 + static_cast<std::uint64_t>(power_loss));
        p.sourced = true;
        p.source_delay = 150ms;  // fetches in flight when the leader goes
        p.schedule = {at(100ms, {.kind = K::crash, .node = leader, .power_loss = power_loss}),
                      at(700ms, {.kind = K::crash, .node = leader})};
        World w{p};
        const auto out = w.run();
        BOOST_CHECK_GE(out.elections, 3U);
    }
}

BOOST_AUTO_TEST_CASE(restore_guest_writes_race_hydration, *boost::unit_test::timeout(120)) {
    // Mostly writes and a slow source: guest writes land in chunks whose
    // fetch is in flight, before and after its hydrate entries, and the
    // guest's bytes must win either way.
    auto p = quiet(first_named_seed + 37);
    p.sourced = true;
    p.write_ratio = 0.8;
    p.source_delay = 100ms;
    p.source_holes = {};
    World w{p};
    const auto out = w.run();
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(restore_zero_waits_for_hydration, *boost::unit_test::timeout(60)) {
    // A zero of a chunk not yet in waits for it: otherwise the fetch that
    // lands after would fill the zeroed (unwritten) blocks with the
    // source's old content.
    auto p = quiet(first_named_seed + 38);
    p.sourced = true;
    p.source_delay = 100ms;
    World w{p};
    w.start();
    BOOST_REQUIRE(w.serve(proto::HoldV2Opcode::write_zeroes, 16, 4).status == S::ok);
    const auto r = w.serve(proto::HoldV2Opcode::read, 16, 16);
    BOOST_REQUIRE(r.status == S::ok);
    BOOST_CHECK(std::ranges::all_of(std::span{r.data}.first(4 * bs),
                                    [](std::byte b) { return b == std::byte{0}; }));
    const auto rest = World::source_blocks(20, 12);
    BOOST_CHECK(std::ranges::equal(std::span{r.data}.subspan(4 * bs), rest));
}

BOOST_AUTO_TEST_CASE(restore_under_another_key, *boost::unit_test::timeout(60)) {
    // khold cannot re-encrypt: reads and zeros of chunks not yet in answer
    // not_hydrated, and oar-blk's hydrate writes bring them in, a chunk
    // counting once a committed one covers it whole.
    auto p = quiet(first_named_seed + 39);
    p.sourced = true;
    p.source_flags = proto::source_flags::foreign_key;
    World w{p};
    w.start();
    BOOST_CHECK(w.serve(proto::HoldV2Opcode::read, 0, 4).status == S::not_hydrated);
    BOOST_CHECK(w.serve(proto::HoldV2Opcode::discard, 20, 2).status == S::not_hydrated);
    BOOST_CHECK_EQUAL(w.cluster().members[0].group->unhydrated_chunks(), 4U);
    // Chunk 0 whole, and half of chunk 1 (a part stays in one unit).
    BOOST_REQUIRE(w.serve(proto::HoldV2Opcode::write, 0, 16, proto::hold_flags::hydrate,
                          World::source_blocks(0, 16))
                      .status == S::ok);
    BOOST_REQUIRE(w.serve(proto::HoldV2Opcode::write, 16, 8, proto::hold_flags::hydrate,
                          World::source_blocks(16, 8))
                      .status == S::ok);
    BOOST_REQUIRE(krg::wait_until([&] {
        w.serve(proto::HoldV2Opcode::read, 0, 1);  // steps the world
        return w.cluster().members[0].group->unhydrated_chunks() == 3U &&
               w.cluster().members[1].group->unhydrated_chunks() == 3U;
    }));
    const auto r = w.serve(proto::HoldV2Opcode::read, 0, 16);
    BOOST_REQUIRE(r.status == S::ok);
    BOOST_CHECK(std::ranges::equal(r.data, World::source_blocks(0, 16)));
    // Written blocks of an unhydrated chunk read; the rest do not.
    BOOST_CHECK(w.serve(proto::HoldV2Opcode::read, 16, 8).status == S::ok);
    BOOST_CHECK(w.serve(proto::HoldV2Opcode::read, 16, 9).status == S::not_hydrated);
    // Nothing fetched: no source to fetch from.
    BOOST_CHECK_EQUAL(w.hydration_fetches(), 0U);
}

BOOST_AUTO_TEST_CASE(restore_follower_back_after_hydration_keeps_zeros,
                     *boost::unit_test::timeout(120)) {
    // A data follower away while the group hydrates a chunk, and the guest
    // zeroes part of it, comes back through a snapshot (the log past it is
    // compacted) and is elected. It must know the chunk is hydrated: were
    // it to fetch it from the source again, the hydrate it proposed would
    // refill the zeroed blocks with the source's content on every replica.
    auto p = quiet(first_named_seed + 60);
    p.sourced = true;
    p.source_holes = {};
    p.source_delay = 150ms;  // the walker's first fetch lands after the stop
    p.snapshot_threshold = 40;
    World w{p};
    w.start();
    BOOST_REQUIRE(w.step_until([&] { return w.cluster().leader() != nullptr; }));
    w.act({.kind = K::stop, .node = data_follower});
    const auto away = w.last_fault_node();
    BOOST_REQUIRE(away != 0);
    // Chunk 1 comes in while it is away, then the guest zeroes 4 blocks.
    BOOST_REQUIRE(w.serve(proto::HoldV2Opcode::read, 16, 16).status == S::ok);
    BOOST_REQUIRE(w.serve(proto::HoldV2Opcode::write_zeroes, 16, 4).status == S::ok);
    for (std::uint64_t i = 0; i < 8; ++i) {  // past the compaction threshold
        BOOST_REQUIRE(
            w.serve(proto::HoldV2Opcode::write, 40, 1, 0, World::source_blocks(40, 1)).status ==
            S::ok);
    }
    auto* l = w.cluster().leader();
    BOOST_REQUIRE(l != nullptr);
    const auto stays = l->get_node_id();
    const auto through = w.group_of(stays)->apply_mark();
    w.act({.kind = K::start, .node = away});
    // Caught up (through what the leader had applied) and rebuilt.
    BOOST_REQUIRE(w.step_until([&] {
        auto* g = w.group_of(away);
        return g != nullptr && g->rebuilding_blocks() == 0 && g->apply_mark() >= through;
    }));
    BOOST_CHECK(w.snapshot_index(away) > krg::seed_index);
    BOOST_CHECK(w.group_of(away)->hydrated(1));
    // The other data member stops: the one that was away leads now.
    w.act({.kind = K::stop, .node = stays});
    const auto r = w.serve(proto::HoldV2Opcode::read, 16, 16);
    BOOST_REQUIRE(r.status == S::ok);
    BOOST_CHECK(std::ranges::all_of(std::span{r.data}.first(4 * bs),
                                    [](std::byte b) { return b == std::byte{0}; }));
    BOOST_CHECK(
        std::ranges::equal(std::span{r.data}.subspan(4 * bs), World::source_blocks(20, 12)));
}

BOOST_AUTO_TEST_CASE(random_seeds, *boost::unit_test::timeout(3600)) {
    const auto first = env_number("KYTHIRA_KHOLD_SIM_FIRST_SEED").value_or(1);
    const auto count = env_number("KYTHIRA_KHOLD_SIM_SEEDS").value_or(default_seeds);
    Outcome total;
    for (auto seed = first; seed < first + count; ++seed) {
        // The seed prints with any failure: the per-seed message is only
        // shown at --log_level=message, which CI does not set, and a
        // failure that names no seed cannot be replayed.
        BOOST_TEST_CONTEXT("seed " << seed) {
            Params p;
            p.seed = seed;
            World w{p};
            const auto out = w.run();
            total.ops += out.ops;
            total.acked_writes += out.acked_writes;
            total.faults += out.faults;
            total.elections += out.elections;
        }
    }
    BOOST_TEST_MESSAGE("random seeds " << first << ".." << first + count - 1 << ": " << total.ops
                                       << " ops, " << total.acked_writes << " writes acked, "
                                       << total.faults << " faults, " << total.elections
                                       << " elections");
    BOOST_CHECK_GT(total.acked_writes, 0U);
}
