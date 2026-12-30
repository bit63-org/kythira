// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 7 (.kiro/specs/khold-block-service/ Requirements 2.5, 2.6,
// 6.1-6.5, 7.3, 8.3 and 13.1): the stripe group without a Raft node. The
// command codec; columns of a striped volume; admission against the
// applied layout; per-group QoS; the membership plan from a layout; lagging
// reports; and the group itself driven as the node would drive it, on the
// in-memory file layer: writes stored at append time with descriptors in
// the log, reads gated on uncommitted overlaps, truncations and restarts
// recorded as suspect, restored payloads after a restart, reconcile on
// election, layouts by epoch, a witness's descriptors, and store failure.
// khold_stripe_group_raft_test runs the same group under real Raft nodes.

#define BOOST_TEST_MODULE khold_stripe_group_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>
#include <kythira/khold/group_command.hpp>
#include <kythira/khold/node_id.hpp>
#include <kythira/khold/stripe_group.hpp>

#include "khold_test_layout.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <vector>

namespace kh = kythira::khold;
namespace proto = ak::proto;
using S = proto::HoldV2Status;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint32_t su = 1U << 16U;  // 64 KiB: 16 blocks a unit
constexpr std::uint64_t vol_blocks = 1024;
constexpr std::size_t width = 4;
constexpr std::uint64_t seed = 99;
constexpr const char* dir = "/d0/g";

auto group_id() -> std::uint64_t {
    return khold_test::first_group_id;
}

auto blocks_of(std::size_t n, std::uint64_t s)
    -> std::pair<std::vector<std::byte>, std::vector<std::uint32_t>> {
    std::mt19937_64 rng{s};
    std::vector<std::byte> d(n * bs);
    for (auto& b : d) {
        b = static_cast<std::byte>(rng());
    }
    std::vector<std::uint32_t> c;
    for (std::size_t i = 0; i < n; ++i) {
        c.push_back(ak::crc32c::of(std::span{d}.subspan(i * bs, bs)));
    }
    return {d, c};
}

auto write_cmd(std::uint64_t lba, std::size_t n, std::uint64_t s) -> kh::GroupCommand {
    auto [d, c] = blocks_of(n, s);
    kh::GroupCommand cmd;
    cmd.kind = kh::CommandKind::write;
    cmd.lba = lba;
    cmd.blocks = static_cast<std::uint32_t>(n);
    cmd.epoch = 1;
    cmd.attachment_id = khold_test::attachment_id;
    cmd.generation = khold_test::generation;
    cmd.crcs = c;
    cmd.payload = d;
    return cmd;
}

auto layout_cmd(std::uint64_t epoch) -> std::vector<std::byte> {
    kh::GroupCommand c;
    c.kind = kh::CommandKind::layout;
    c.epoch = epoch;
    c.payload = khold_test::frame(khold_test::layout(epoch, vol_blocks, bs, su, width));
    return kh::encode_command(c);
}

struct Replica {
    kh::MemFileLayer files;
    std::shared_ptr<kh::StripeGroup> group;

    Replica() {
        BOOST_REQUIRE(files.make_dir("/d0").has_value());
        auto s = kh::BlockStore::create(files, dir, {group_id(), 1, vol_blocks / width, bs});
        BOOST_REQUIRE(s.has_value());
        group = std::make_shared<kh::StripeGroup>(group_id(), std::move(*s));
    }

    // Power loss and restart.
    auto restart(std::uint64_t crash_seed) -> void {
        group.reset();
        files.crash(crash_seed);
        auto s = kh::BlockStore::open(files, dir);
        BOOST_REQUIRE(s.has_value());
        group = std::make_shared<kh::StripeGroup>(group_id(), std::move(*s));
    }

    auto read(std::uint64_t lba, std::size_t n) -> std::vector<std::byte> {
        std::vector<std::byte> out(n * bs);
        std::vector<std::uint32_t> crcs(n);
        auto bad = group->read(lba, out, crcs);
        BOOST_REQUIRE(bad.has_value());
        BOOST_CHECK(bad->empty());
        return out;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(command_codec_round_trips_and_refuses, *boost::unit_test::timeout(30)) {
    auto w = write_cmd(5, 3, seed);
    auto bytes = kh::encode_command(w);
    auto back = kh::decode_command(bytes, bs);
    BOOST_REQUIRE(back.has_value());
    BOOST_CHECK(*back == w);

    auto d = kh::describe_command(w);
    BOOST_CHECK(d.is_descriptor());
    BOOST_CHECK(d.payload.empty());
    BOOST_CHECK(*kh::decode_command(kh::encode_command(d), bs) == d);

    // Payload of the wrong length, unknown flags, kind, blocks out of range.
    auto cut = bytes;
    cut.pop_back();
    BOOST_CHECK(!kh::decode_command(cut, bs).has_value());
    BOOST_CHECK(!kh::decode_command(bytes, bs / 8).has_value());
    auto bad_flags = w;
    bad_flags.flags = 0x80;
    BOOST_CHECK(kh::decode_command(kh::encode_command(bad_flags), bs).error() ==
                kh::CommandError::bad_flags);
    // `hydrated` (task 28b): a range and nothing else, any length.
    kh::GroupCommand marker;
    marker.kind = kh::CommandKind::hydrated;
    marker.lba = 4096;
    marker.blocks = kh::GroupCommand::max_blocks * 4;
    BOOST_CHECK(*kh::decode_command(kh::encode_command(marker), bs) == marker);
    auto marker_bad = marker;
    marker_bad.blocks = 0;
    BOOST_CHECK(kh::decode_command(kh::encode_command(marker_bad), bs).error() ==
                kh::CommandError::bad_length);
    marker_bad = marker;
    marker_bad.flags = kh::command_flags::settles;
    BOOST_CHECK(kh::decode_command(kh::encode_command(marker_bad), bs).error() ==
                kh::CommandError::bad_flags);
    marker_bad.flags = 0;
    marker_bad.crcs = {1};
    BOOST_CHECK(kh::decode_command(kh::encode_command(marker_bad), bs).error() ==
                kh::CommandError::bad_length);
    auto bad_kind = bytes;
    bad_kind[3] = std::byte{9};
    BOOST_CHECK(kh::decode_command(bad_kind, bs).error() == kh::CommandError::bad_kind);
    kh::GroupCommand z;
    z.kind = kh::CommandKind::zero;
    z.lba = 1;
    z.blocks = 0;
    BOOST_CHECK(kh::decode_command(kh::encode_command(z), bs).error() ==
                kh::CommandError::bad_length);
    z.blocks = kh::GroupCommand::max_blocks + 1;
    BOOST_CHECK(kh::decode_command(kh::encode_command(z), bs).error() ==
                kh::CommandError::bad_length);
    z.blocks = 2;
    BOOST_CHECK(kh::decode_command(kh::encode_command(z), bs).has_value());
}

BOOST_AUTO_TEST_CASE(columns_map_every_volume_block_once, *boost::unit_test::timeout(30)) {
    auto l = khold_test::layout(1, vol_blocks, bs, su, width);
    std::map<std::pair<std::uint32_t, std::uint64_t>, std::uint64_t> seen;
    for (std::uint32_t g = 0; g < width; ++g) {
        auto geo = kh::ColumnGeometry::of(l, khold_test::first_group_id + g);
        BOOST_REQUIRE(geo.has_value());
        BOOST_CHECK_EQUAL(geo->column_blocks(), vol_blocks / width);
        for (std::uint64_t lba = 0; lba < vol_blocks; ++lba) {
            auto col = geo->to_column(lba, 1);
            const bool mine = proto::group_index_of(l, lba) == g;
            BOOST_REQUIRE_EQUAL(col.has_value(), mine);
            if (col) {
                BOOST_CHECK(seen.emplace(std::pair{g, *col}, lba).second);
                BOOST_CHECK_EQUAL(geo->to_volume(*col), lba);
                BOOST_CHECK_LT(*col, geo->column_blocks());
            }
        }
    }
    BOOST_CHECK_EQUAL(seen.size(), vol_blocks);
    auto geo = *kh::ColumnGeometry::of(l, khold_test::first_group_id);
    const auto unit = geo.unit_blocks();
    BOOST_CHECK(geo.to_column(0, unit).has_value());
    BOOST_CHECK(!geo.to_column(1, unit).has_value());  // crosses into group 1
    BOOST_CHECK(!geo.to_column(vol_blocks, 1).has_value());
    BOOST_CHECK(!kh::ColumnGeometry::of(l, 1).has_value());
}

BOOST_AUTO_TEST_CASE(admission_follows_the_applied_layout, *boost::unit_test::timeout(30)) {
    using kh::Access;
    auto l = khold_test::layout(3, vol_blocks, bs, su, width);
    const auto a = khold_test::attachment_id;
    const auto g = khold_test::generation;
    BOOST_CHECK(kh::admit(nullptr, 3, a, g, Access::read) == S::stale_epoch);
    BOOST_CHECK(kh::admit(&l, 3, a, g, Access::write) == S::ok);
    BOOST_CHECK(kh::admit(&l, 2, a, g, Access::write) == S::stale_epoch);
    BOOST_CHECK(kh::admit(&l, 4, a, g, Access::write) == S::stale_epoch);
    BOOST_CHECK(kh::admit(&l, 3, a, g - 1, Access::write) == S::fenced);
    BOOST_CHECK(kh::admit(&l, 3, a + 1, g, Access::read) == S::fenced);
    l.attachments[0].mode = proto::AttachMode::ro;
    BOOST_CHECK(kh::admit(&l, 3, a, g, Access::read) == S::ok);
    BOOST_CHECK(kh::admit(&l, 3, a, g, Access::write) == S::read_only);
    // A copier (attachment 0) only while the layout is a migration's end.
    BOOST_CHECK(kh::admit(&l, 3, 0, 0, Access::copy) == S::fenced);
    l.flags |= proto::layout_flags::mirror_target;
    BOOST_CHECK(kh::admit(&l, 3, 0, 0, Access::copy) == S::ok);
    BOOST_CHECK(kh::admit(&l, 3, a, g, Access::copy) == S::fenced);
    l.flags |= proto::layout_flags::io_suspended;
    BOOST_CHECK(kh::admit(&l, 3, a, g, Access::read) == S::io_suspended);
}

BOOST_AUTO_TEST_CASE(group_qos_shares_the_volume_limit, *boost::unit_test::timeout(30)) {
    using clock = kh::GroupQos::clock;
    auto l = khold_test::layout(1, vol_blocks, bs, su, width);
    kh::GroupQos q;
    const auto t0 = clock::now();
    q.configure(l, t0);
    // iops 3000 / 4 groups * 2 (skew 100 %) = 1500 a second, burst the same.
    constexpr int share = 1500;
    int admitted = 0;
    for (int i = 0; i < 2 * share; ++i) {
        if (!q.admit(t0, bs)) {
            ++admitted;
        }
    }
    BOOST_CHECK_EQUAL(admitted, share);
    auto wait = q.admit(t0, bs);
    BOOST_REQUIRE(wait.has_value());
    BOOST_CHECK_GT(wait->count(), 0);
    // Half a second refills half the bucket.
    const auto later = t0 + std::chrono::milliseconds{500};
    admitted = 0;
    for (int i = 0; i < share; ++i) {
        if (!q.admit(later, bs)) {
            ++admitted;
        }
    }
    BOOST_CHECK(admitted >= share / 2 - 1 && admitted <= share / 2 + 1);
    // A 1 MiB part counts four 256 KiB units.
    kh::GroupQos q2;
    q2.configure(l, t0);
    admitted = 0;
    for (int i = 0; i < share; ++i) {
        if (!q2.admit(t0, kh::GroupQos::mib)) {
            ++admitted;
        }
    }
    // Bytes bind first: 125 MiB/s / 4 * 2 = 62.5 MiB of burst.
    BOOST_CHECK(admitted >= 62 && admitted <= 63);
}

BOOST_AUTO_TEST_CASE(membership_plan_adds_promotes_then_removes, *boost::unit_test::timeout(30)) {
    using A = kh::MembershipAction;
    auto group = khold_test::layout(1, vol_blocks, bs, su, 1).groups[0];  // 1, 2 data; 3 witness
    kh::GroupMembership m{{1, 2, 3}, {3}, {}, false};
    BOOST_CHECK(!kh::next_membership_step(group, m).has_value());

    // Replace data replica 2 by 4.
    group.members[1].server_id = 4;
    std::ranges::sort(group.members, {}, &proto::LayoutMember::server_id);
    auto s = kh::next_membership_step(group, m);
    BOOST_REQUIRE(s.has_value());
    BOOST_CHECK(*s == (kh::MembershipStep{A::add_learner, 4}));
    m.learners = {4};
    BOOST_CHECK(*kh::next_membership_step(group, m) ==
                (kh::MembershipStep{A::promote_to_voter, 4}));
    m.learners.clear();
    m.voters = {1, 2, 3, 4};
    BOOST_CHECK(*kh::next_membership_step(group, m) == (kh::MembershipStep{A::remove_voter, 2}));
    m.joint = true;
    BOOST_CHECK(!kh::next_membership_step(group, m).has_value());
    m = {{1, 3, 4}, {3}, {}, false};
    BOOST_CHECK(!kh::next_membership_step(group, m).has_value());

    // A new witness comes in as a learner and is promoted as a witness; the
    // old one leaves.
    group = khold_test::layout(1, vol_blocks, bs, su, 1).groups[0];
    group.members[2].server_id = 5;
    m = {{1, 2, 3}, {3}, {5}, false};
    BOOST_CHECK(*kh::next_membership_step(group, m) ==
                (kh::MembershipStep{A::promote_to_witness, 5}));
    m = {{1, 2, 3, 5}, {3, 5}, {}, false};
    BOOST_CHECK(*kh::next_membership_step(group, m) == (kh::MembershipStep{A::remove_voter, 3}));

    // A data voter the layout now calls a witness leaves first.
    group = khold_test::layout(1, vol_blocks, bs, su, 1).groups[0];
    m = {{1, 2, 3}, {}, {}, false};
    BOOST_CHECK(*kh::next_membership_step(group, m) == (kh::MembershipStep{A::remove_voter, 3}));
    // A learner outside the layout is dropped.
    m = {{1, 2, 3}, {3}, {9}, false};
    BOOST_CHECK(*kh::next_membership_step(group, m) == (kh::MembershipStep{A::remove_learner, 9}));
}

BOOST_AUTO_TEST_CASE(lagging_reports_only_changes, *boost::unit_test::timeout(30)) {
    kh::LaggingReporter r;
    constexpr std::uint64_t vol = 1;
    constexpr std::uint64_t grp = 2;
    constexpr std::uint64_t epoch = 3;
    constexpr std::uint64_t term = 4;
    auto f = r.update({2}, vol, grp, epoch, term);
    BOOST_REQUIRE_EQUAL(f.size(), 1U);
    BOOST_CHECK(f[0].kind == proto::GroupFaultKind::lagging);
    BOOST_CHECK_EQUAL(f[0].suspect, 2U);
    BOOST_CHECK(r.update({2}, vol, grp, epoch, term).empty());
    f = r.update({}, vol, grp, epoch, term);
    BOOST_REQUIRE_EQUAL(f.size(), 1U);
    BOOST_CHECK(f[0].kind == proto::GroupFaultKind::caught_up);
}

BOOST_AUTO_TEST_CASE(append_stores_blocks_and_logs_descriptors, *boost::unit_test::timeout(30)) {
    Replica r;
    auto w = write_cmd(8, 4, seed);
    auto stored = r.group->on_append(1, kh::encode_command(w));
    auto d = kh::decode_command(stored, bs);
    BOOST_REQUIRE(d.has_value());
    BOOST_CHECK(d->is_descriptor());
    BOOST_CHECK(d->payload.empty());
    BOOST_CHECK(d->crcs == w.crcs);
    // In place before commit; the read gate holds reads until it applies.
    BOOST_CHECK(r.read(8, 4) == w.payload);
    auto g = r.group->read_gate(10, 1);
    BOOST_CHECK(g.status == S::ok);
    BOOST_CHECK_EQUAL(g.wait_for_index, 1U);
    BOOST_CHECK_EQUAL(r.group->read_gate(12, 4).wait_for_index, 0U);
    // The node reads its own log back: the payload is in the window.
    BOOST_CHECK(r.group->rehydrate(1, stored) == kh::encode_command(w));
    r.group->sync();
    r.group->apply(kh::encode_command(w), 1);
    BOOST_CHECK_EQUAL(r.group->read_gate(10, 1).wait_for_index, 0U);
    BOOST_CHECK_EQUAL(r.group->apply_mark(), 1U);
    BOOST_CHECK_EQUAL(r.group->written_blocks(), 4U);
}

BOOST_AUTO_TEST_CASE(corrupt_payload_refuses_the_append_only, *boost::unit_test::timeout(30)) {
    Replica r;
    auto w = write_cmd(0, 2, seed);
    w.payload[3] ^= std::byte{1};
    BOOST_CHECK_THROW((void)r.group->on_append(1, kh::encode_command(w)), kh::StripeGroupError);
    BOOST_CHECK(!r.group->failed());
    BOOST_CHECK_THROW((void)r.group->on_append(2, std::vector<std::byte>(3)), kh::StripeGroupError);
}

BOOST_AUTO_TEST_CASE(truncated_entries_become_suspect, *boost::unit_test::timeout(30)) {
    Replica r;
    (void)r.group->on_append(1, kh::encode_command(write_cmd(0, 2, seed)));
    (void)r.group->on_append(2, kh::encode_command(write_cmd(20, 3, seed + 1)));
    (void)r.group->on_append(3, kh::encode_command(write_cmd(40, 1, seed + 2)));
    r.group->sync();
    r.group->apply(kh::encode_command(write_cmd(0, 2, seed)), 1);
    r.group->on_truncate(2);
    const std::vector<kh::BlockRange> want{{20, 3}, {40, 1}};
    BOOST_CHECK(r.group->suspect() == want);
    BOOST_CHECK_EQUAL(r.group->read_gate(20, 1).wait_for_index, 0U);
    // Durable at once.
    r.restart(seed);
    BOOST_CHECK(r.group->suspect() == want);
}

BOOST_AUTO_TEST_CASE(restart_marks_unapplied_entries_and_restores_payloads,
                     *boost::unit_test::timeout(30)) {
    Replica r;
    auto w1 = write_cmd(0, 2, seed);
    auto w2 = write_cmd(1, 2, seed + 1);  // overlaps w1's second block
    std::map<std::uint64_t, std::vector<std::byte>> log;
    log[1] = r.group->on_append(1, kh::encode_command(w1));
    log[2] = r.group->on_append(2, kh::encode_command(w2));
    r.group->sync();
    r.group->apply(kh::encode_command(w1), 1);
    r.group->sync();  // apply mark 1 durable; entry 2's blocks synced too
    // Entry 3 is appended in place but never synced: power loss may drop,
    // tear or keep any of its blocks.
    auto w3 = write_cmd(2, 2, seed + 2);
    log[3] = r.group->on_append(3, kh::encode_command(w3));
    r.restart(seed);
    BOOST_CHECK_EQUAL(r.group->apply_mark(), 1U);
    r.group->recover_suspect(log);
    // Block 1 holds entry 2's synced bytes, as its descriptor says: not
    // suspect. Blocks 2 and 3 are suspect unless they hold entry 3's bytes.
    for (const auto& range : r.group->suspect()) {
        BOOST_CHECK(range.lba >= 2 && range.end() <= 4);
    }
    for (const std::uint64_t lba : {2U, 3U}) {
        const bool suspect = std::ranges::any_of(r.group->suspect(), [&](const kh::BlockRange& x) {
            return x.lba <= lba && lba < x.end();
        });
        if (!suspect) {
            BOOST_CHECK(std::ranges::equal(r.read(lba, 1),
                                           std::span{w3.payload}.subspan((lba - 2) * bs, bs)));
        }
    }

    // Entry 1 read back after the restart: the store's current content,
    // flagged restored, since block 1 now holds entry 2's bytes.
    auto full = kh::decode_command(r.group->rehydrate(1, log[1]), bs);
    BOOST_REQUIRE(full.has_value());
    BOOST_CHECK(!full->is_descriptor());
    BOOST_CHECK((full->flags & kh::command_flags::restored) != 0);
    BOOST_CHECK(
        std::ranges::equal(std::span{full->payload}.first(bs), std::span{w1.payload}.first(bs)));
    BOOST_CHECK(
        std::ranges::equal(std::span{full->payload}.subspan(bs), std::span{w2.payload}.first(bs)));

    // A replica that receives it records the range as suspect.
    Replica other;
    (void)other.group->on_append(1, kh::encode_command(*full));
    const std::vector<kh::BlockRange> got{{0, 2}};
    BOOST_CHECK(other.group->suspect() == got);
}

BOOST_AUTO_TEST_CASE(reconcile_rewrites_the_union_before_reads, *boost::unit_test::timeout(30)) {
    Replica leader;
    // Its own suspect range, a member's report, and an unapplied entry.
    (void)leader.group->on_append(1, kh::encode_command(write_cmd(10, 2, seed)));
    leader.group->on_truncate(1);
    (void)leader.group->on_append(1, kh::encode_command(write_cmd(30, 1, seed + 1)));
    const std::array<kh::BlockRange, 1> reported{{{50, 2}}};
    leader.group->add_member_suspect(reported);
    auto plan = leader.group->begin_reconcile(1);
    BOOST_REQUIRE(plan.has_value());
    BOOST_CHECK(plan->unreadable.empty());
    BOOST_CHECK_EQUAL(plan->commands.size(), 3U);  // 30, 50, 51 from its own content
    // Its own suspect blocks need a peer's copy.
    const std::vector<kh::BlockRange> own{{10, 2}};
    BOOST_CHECK(plan->needs_peer == own);
    BOOST_CHECK(leader.group->read_gate(11, 1).status == S::repairing);
    BOOST_CHECK(leader.group->read_gate(51, 1).status == S::repairing);
    BOOST_CHECK(leader.group->read_gate(20, 1).status == S::ok);

    // A follower applies the same commands and converges on the leader's
    // bytes; reconcile clears the ranges everywhere.
    Replica follower;
    const std::array<kh::BlockRange, 1> fsus{{{50, 2}}};
    (void)follower.group->on_append(1, kh::encode_command(write_cmd(50, 2, seed + 7)));
    follower.group->on_truncate(1);
    BOOST_CHECK(follower.group->suspect() == std::vector<kh::BlockRange>(fsus.begin(), fsus.end()));
    // A peer whose log matches holds good bytes for 10 and 11; one whose
    // blocks there are suspect has nothing to give.
    Replica peer;
    (void)peer.group->on_append(1, kh::encode_command(write_cmd(10, 2, seed + 9)));
    peer.group->sync();
    BOOST_CHECK(!follower.group->copy_out({50, 2}).has_value());
    auto copied = peer.group->copy_out(own.front());
    BOOST_REQUIRE(copied.has_value());
    auto commands = plan->commands;
    commands.push_back(*copied);
    std::uint64_t index = 2;
    for (const auto& c : commands) {
        auto bytes = kh::encode_command(c);
        (void)leader.group->on_append(index, bytes);
        (void)follower.group->on_append(index, bytes);
        leader.group->sync();
        follower.group->sync();
        leader.group->apply(bytes, index);
        follower.group->apply(bytes, index);
        ++index;
    }
    BOOST_CHECK(leader.group->reconciling().empty());
    BOOST_CHECK(leader.group->suspect().empty());
    BOOST_CHECK(follower.group->suspect().empty());
    BOOST_CHECK(leader.group->read_gate(51, 1).status == S::ok);
    BOOST_CHECK(leader.group->read_gate(10, 2).status == S::ok);
    for (const std::uint64_t lba : {10U, 11U, 30U, 50U, 51U}) {
        BOOST_CHECK(leader.read(lba, 1) == follower.read(lba, 1));
    }
    BOOST_CHECK(leader.read(10, 2) == peer.read(10, 2));
}

BOOST_AUTO_TEST_CASE(layouts_apply_in_epoch_order, *boost::unit_test::timeout(30)) {
    Replica r;
    const auto a = khold_test::attachment_id;
    const auto g = khold_test::generation;
    BOOST_CHECK(r.group->admit(1, a, g, kh::Access::write) == S::stale_epoch);
    auto l2 = layout_cmd(2);
    (void)r.group->on_append(1, l2);
    r.group->apply(l2, 1);
    BOOST_CHECK_EQUAL(r.group->layout_epoch(), 2U);
    BOOST_CHECK(r.group->admit(2, a, g, kh::Access::write) == S::ok);
    BOOST_REQUIRE(r.group->geometry().has_value());
    BOOST_CHECK_EQUAL(r.group->geometry()->index, 0U);
    // An older epoch committed later changes nothing.
    auto l1 = layout_cmd(1);
    r.group->apply(l1, 2);
    BOOST_CHECK_EQUAL(r.group->layout_epoch(), 2U);
    // Proposals: newer only, and only for this group.
    BOOST_CHECK(!r.group->layout_command(
        khold_test::frame(khold_test::layout(2, vol_blocks, bs, su, width))));
    BOOST_CHECK(r.group->layout_command(
        khold_test::frame(khold_test::layout(3, vol_blocks, bs, su, width))));
    auto other = khold_test::layout(3, vol_blocks, bs, su, width);
    for (auto& grp : other.groups) {
        grp.group_id += width;
    }
    BOOST_CHECK(!r.group->layout_command(khold_test::frame(other)));
    // The snapshot carries the layout.
    auto snap = r.group->snapshot_state();
    Replica fresh;
    fresh.group->restore_snapshot(snap, 2);
    BOOST_CHECK_EQUAL(fresh.group->layout_epoch(), 2U);
    BOOST_CHECK_EQUAL(fresh.group->apply_mark(), 2U);
    // Nothing was ever written, so the changed-region map leaves nothing
    // for the new member to rebuild.
    BOOST_CHECK(fresh.group->suspect().empty());
}

BOOST_AUTO_TEST_CASE(witness_keeps_descriptors_only, *boost::unit_test::timeout(30)) {
    auto witness = std::make_shared<kh::StripeGroup>(group_id(), bs);
    BOOST_CHECK(witness->is_witness());
    auto w = write_cmd(4, 2, seed);
    // A leader sends it the descriptor.
    auto d = kh::encode_command(kh::describe_command(w));
    auto stored = witness->on_append(1, d);
    BOOST_CHECK(stored == d);
    BOOST_CHECK(witness->rehydrate(1, stored) == d);
    witness->sync();
    BOOST_CHECK_EQUAL(witness->read_gate(5, 1).wait_for_index, 1U);
    witness->on_truncate(1);
    const std::vector<kh::BlockRange> want{{4, 2}};
    BOOST_CHECK(witness->suspect() == want);
    // It applies layouts.
    auto l = layout_cmd(5);
    (void)witness->on_append(1, l);
    witness->apply(l, 1);
    BOOST_CHECK_EQUAL(witness->layout_epoch(), 5U);
}

BOOST_AUTO_TEST_CASE(store_failure_stops_every_barrier, *boost::unit_test::timeout(30)) {
    Replica r;
    (void)r.group->on_append(1, kh::encode_command(write_cmd(0, 1, seed)));
    r.files.add_fault({"/data", kh::MemOp::sync});
    BOOST_CHECK_THROW(r.group->sync(), kh::StripeGroupError);
    BOOST_CHECK(r.group->failed());
    r.files.clear_faults();
    BOOST_CHECK_THROW(r.group->sync(), kh::StripeGroupError);
    BOOST_CHECK_THROW((void)r.group->on_append(2, kh::encode_command(write_cmd(1, 1, seed))),
                      kh::StripeGroupError);
    auto l = layout_cmd(1);
    r.group->apply(l, 1);
    BOOST_CHECK(r.group->admit(1, khold_test::attachment_id, khold_test::generation,
                               kh::Access::read) == S::io_error);
}

BOOST_AUTO_TEST_CASE(sink_and_state_machine_adaptors, *boost::unit_test::timeout(30)) {
    struct Entry {
        std::uint64_t _index{0};
        std::vector<std::byte> _command;
        [[nodiscard]] auto index() const -> std::uint64_t { return _index; }
        [[nodiscard]] auto command() const -> const std::vector<std::byte>& { return _command; }
    };
    Replica r;
    kh::StripeGroupSink<Entry> sink{r.group};
    kh::StripeGroupStateMachine sm{r.group};
    auto w = write_cmd(2, 1, seed);
    Entry e{1, kh::encode_command(w)};
    auto d = sink.on_append(e);
    BOOST_CHECK(kh::decode_command(d.command(), bs)->is_descriptor());
    BOOST_CHECK(sink.has_payload(d));
    BOOST_CHECK(sink.rehydrate(d)->command() == e.command());
    BOOST_CHECK(sink.describe(e).command() == d.command());
    sink.sync();
    (void)sm.apply(e.command(), 1);
    BOOST_CHECK_EQUAL(r.group->apply_mark(), 1U);
    BOOST_CHECK(!sm.get_state().empty());
}

// A block suspect only because a read failed settles from its own copy
// (a leader's reread, a peer's copy_out) once it reads clean, never while
// an unapplied entry still moves it, and never once suspect otherwise.
BOOST_AUTO_TEST_CASE(an_unreadable_block_settles_once_it_reads_clean,
                     *boost::unit_test::timeout(30)) {
    Replica r;
    auto first = kh::encode_command(write_cmd(10, 2, 41));
    (void)r.group->on_append(1, first);
    r.group->sync();
    r.group->apply(first, 1);

    r.files.add_fault({"/data", kh::MemOp::read});
    BOOST_CHECK(!r.group->reread({10, 1}).has_value());
    const std::array<std::uint64_t, 2> bad{10, 11};
    BOOST_REQUIRE(r.group->mark_unreadable(bad));
    BOOST_CHECK(!r.group->suspect().empty());
    BOOST_CHECK(!r.group->copy_out({10, 2}).has_value());  // still unreadable
    r.files.clear_faults();

    auto second = kh::encode_command(write_cmd(10, 1, 42));
    (void)r.group->on_append(2, second);
    r.group->sync();
    BOOST_CHECK(!r.group->reread({10, 1}).has_value());  // entry 2 not applied
    r.group->apply(second, 2);

    auto c = r.group->reread({10, 1});
    BOOST_REQUIRE(c.has_value());
    BOOST_CHECK(c->kind == kh::CommandKind::reconcile);
    BOOST_CHECK_EQUAL(c->lba, 10U);
    BOOST_REQUIRE_EQUAL(c->crcs.size(), 1U);
    const auto now = r.read(10, 1);
    BOOST_CHECK(std::ranges::equal(c->payload, now));
    BOOST_CHECK_EQUAL(c->crcs[0], ak::crc32c::of(std::span{now}));
    BOOST_CHECK(r.group->copy_out({10, 2}).has_value());

    // Suspect for another reason: a truncated entry over block 11.
    (void)r.group->on_append(3, kh::encode_command(write_cmd(11, 1, 43)));
    r.group->on_truncate(3);
    BOOST_CHECK(r.group->reread({10, 1}).has_value());
    BOOST_CHECK(!r.group->reread({11, 1}).has_value());
    BOOST_CHECK(!r.group->copy_out({10, 2}).has_value());
    // A plain mark_suspect is never only unreadable.
    const std::array<kh::BlockRange, 1> other{{{20, 1}}};
    BOOST_REQUIRE(r.group->mark_suspect(other));
    BOOST_CHECK(!r.group->reread({20, 1}).has_value());
}

// The reason survives a restart: a leader that crashed with blocks
// suspect only because they would not read settles them from its own
// copy afterwards, so a peer whose copy is suspect too (a snapshot
// install, a truncated entry) no longer leaves both stuck. An unapplied
// entry that may have rewritten such a block takes the reason away.
// A restart that cannot read a block past the apply mark (a read error
// at that moment) records it suspect, but checks it again later: once it
// reads clean, holds the data its newest entry gave it, and that entry
// applied, it settles from this copy (reread here, copy_out on a peer).
BOOST_AUTO_TEST_CASE(a_block_a_restart_could_not_read_is_checked_again,
                     *boost::unit_test::timeout(30)) {
    Replica r;
    std::map<std::uint64_t, std::vector<std::byte>> log;
    auto first = kh::encode_command(write_cmd(30, 2, 61));
    log[1] = r.group->on_append(1, first);
    r.group->sync();
    r.group->apply(first, 1);
    r.group->sync();
    // Entry 2 lands and syncs but is not applied before the restart.
    const auto second = write_cmd(30, 2, 62);
    log[2] = r.group->on_append(2, kh::encode_command(second));
    r.group->sync();
    r.restart(seed);
    r.files.add_fault({"/data", kh::MemOp::read});
    r.group->recover_suspect(log);
    BOOST_CHECK(!r.group->suspect().empty());
    r.files.clear_faults();

    BOOST_CHECK(!r.group->reread({30, 1}).has_value());  // entry 2 still pending
    r.group->apply(kh::encode_command(second), 2);
    auto c = r.group->reread({30, 1});
    BOOST_REQUIRE(c.has_value());
    BOOST_CHECK(std::ranges::equal(c->payload, std::span{second.payload}.first(bs)));
    BOOST_CHECK(r.group->copy_out({30, 2}).has_value());

    // Another write changes block 31: no longer the data the restart
    // expected, so it is not vouched for; a truncation forgets block 30.
    auto third = kh::encode_command(write_cmd(31, 1, 63));
    (void)r.group->on_append(3, third);
    r.group->sync();
    r.group->apply(third, 3);
    BOOST_CHECK(!r.group->reread({31, 1}).has_value());
    (void)r.group->on_append(4, kh::encode_command(write_cmd(30, 1, 64)));
    r.group->on_truncate(4);
    BOOST_CHECK(!r.group->reread({30, 1}).has_value());
}

BOOST_AUTO_TEST_CASE(the_unreadable_reason_survives_a_restart, *boost::unit_test::timeout(30)) {
    Replica r;
    std::map<std::uint64_t, std::vector<std::byte>> log;
    auto first = kh::encode_command(write_cmd(10, 4, 51));
    log[1] = r.group->on_append(1, first);
    r.group->sync();
    r.group->apply(first, 1);
    r.group->sync();

    const std::array<std::uint64_t, 4> bad{10, 11, 12, 13};
    BOOST_REQUIRE(r.group->mark_unreadable(bad));
    // Entry 2 rewrites block 13 in place and never syncs: the crash may
    // drop, tear or keep it.
    auto second = write_cmd(13, 1, 52);
    log[2] = r.group->on_append(2, kh::encode_command(second));
    r.restart(seed);
    BOOST_CHECK(r.group->has_unreadable());
    r.group->recover_suspect(log);

    // Blocks 10-12 hold entry 1's bytes, current when they failed to read.
    const auto written = write_cmd(10, 4, 51);
    for (const std::uint64_t lba : {10U, 11U, 12U}) {
        auto c = r.group->reread({lba, 1});
        BOOST_REQUIRE_MESSAGE(c.has_value(), "block " << lba);
        BOOST_CHECK(std::ranges::equal(c->payload,
                                       std::span{written.payload}.subspan((lba - 10) * bs, bs)));
    }
    BOOST_CHECK(r.group->copy_out({10, 3}).has_value());
    // Block 13: unless it holds entry 2's bytes, the reason is gone; and
    // while entry 2 is unapplied nothing settles it from here either way.
    BOOST_CHECK(!r.group->reread({13, 1}).has_value());
    const bool suspect13 = std::ranges::any_of(
        r.group->suspect(), [](const kh::BlockRange& x) { return x.lba <= 13 && 13 < x.end(); });
    BOOST_CHECK(suspect13);

    // A truncation of entry 2 forgets it for good, across another restart.
    r.group->on_truncate(2);
    log.erase(2);
    r.restart(seed + 1);
    r.group->recover_suspect(log);
    BOOST_CHECK(!r.group->reread({13, 1}).has_value());
    BOOST_CHECK(r.group->reread({12, 1}).has_value());
}

// A reconcile must not settle a range that a later entry, truncated
// before the reconcile applied, left holding its own bytes.
BOOST_AUTO_TEST_CASE(an_earlier_reconcile_does_not_settle_a_later_truncated_entry,
                     *boost::unit_test::timeout(30)) {
    Replica r;
    auto rec = write_cmd(10, 1, 51);
    rec.kind = kh::CommandKind::reconcile;
    rec.epoch = 0;
    rec.attachment_id = 0;
    rec.generation = 0;
    auto rec_bytes = kh::encode_command(rec);
    auto later = kh::encode_command(write_cmd(10, 1, 52));
    (void)r.group->on_append(1, rec_bytes);
    (void)r.group->on_append(2, later);
    r.group->sync();
    r.group->on_truncate(2);  // a new leader's log conflicts at 2
    BOOST_CHECK(!r.group->suspect().empty());
    r.group->apply(rec_bytes, 1);
    BOOST_CHECK(!r.group->suspect().empty());
}

// The payload window keeps the newest payloads within its bound; an entry
// pushed out comes back `restored`, from the store (region copy).
BOOST_AUTO_TEST_CASE(the_payload_window_is_bounded, *boost::unit_test::timeout(30)) {
    Replica r;
    const auto one = kh::encode_command(write_cmd(10, 1, 61));
    r.group->set_window_limit(one.size() * 2);
    for (std::uint64_t i = 1; i <= 3; ++i) {
        auto c = kh::encode_command(write_cmd(10 + i, 1, 60 + i));
        (void)r.group->on_append(i, c);
    }
    r.group->sync();
    BOOST_CHECK_EQUAL(r.group->window_bytes(), one.size() * 2);
    const auto stored = r.group->describe(kh::encode_command(write_cmd(11, 1, 61)));
    auto first = kh::decode_command(r.group->rehydrate(1, stored), bs);
    BOOST_REQUIRE(first.has_value());
    BOOST_CHECK((first->flags & kh::command_flags::restored) != 0);
    BOOST_CHECK(std::ranges::equal(first->payload, r.read(11, 1)));
    const auto kept =
        r.group->rehydrate(3, r.group->describe(kh::encode_command(write_cmd(13, 1, 63))));
    BOOST_CHECK(std::ranges::equal(kept, kh::encode_command(write_cmd(13, 1, 63))));
    r.group->on_truncate(3);
    BOOST_CHECK_EQUAL(r.group->window_bytes(), one.size());
    r.group->release_before(3);
    BOOST_CHECK_EQUAL(r.group->window_bytes(), 0U);
}

// A member installing a leader's snapshot rebuilds only the regions written
// after its own applied index, and the blocks of entries it appended past
// that index (the leader's log may have replaced them).
BOOST_AUTO_TEST_CASE(a_snapshot_marks_only_regions_written_since_the_member_applied,
                     *boost::unit_test::timeout(30)) {
    Replica leader;
    Replica follower;
    leader.group->set_region_blocks(16);
    follower.group->set_region_blocks(16);
    const auto first = kh::encode_command(write_cmd(0, 2, 71));
    for (auto* g : {leader.group.get(), follower.group.get()}) {
        (void)g->on_append(1, first);
        g->sync();
        g->apply(first, 1);
    }
    // The follower falls behind: it holds an entry at 2 that the leader's
    // log replaced, and misses 2 and 3.
    (void)follower.group->on_append(2, kh::encode_command(write_cmd(100, 1, 72)));
    follower.group->sync();
    const auto second = kh::encode_command(write_cmd(40, 2, 73));
    const auto third = kh::encode_command(write_cmd(47, 2, 74));  // regions 2 and 3
    (void)leader.group->on_append(2, second);
    (void)leader.group->on_append(3, third);
    leader.group->sync();
    leader.group->apply(second, 2);
    leader.group->apply(third, 3);

    const auto snap = leader.group->snapshot_state();
    follower.group->restore_snapshot(snap, 3);
    const std::vector<kh::BlockRange> regions{{32, 32}};
    BOOST_CHECK(follower.group->suspect() == regions);
    BOOST_CHECK_EQUAL(follower.group->apply_mark(), 3U);
    BOOST_CHECK_EQUAL(follower.group->region_blocks(), 16U);
    // Its entry at 3 did not match, so the node discards its log.
    follower.group->on_truncate(1);
    const std::vector<kh::BlockRange> want{{32, 32}, {100, 1}};
    BOOST_CHECK(follower.group->suspect() == want);
    // Region 0 was written at 1, which the follower had applied: its
    // bytes stand.
    BOOST_CHECK(follower.read(0, 2) == leader.read(0, 2));

    // A follower that already holds the leader's entries through the
    // snapshot (its entry there matched, so the node keeps its log) gets
    // nothing to rebuild.
    Replica caught_up;
    caught_up.group->set_region_blocks(16);
    std::uint64_t at = 1;
    for (const auto& bytes : {first, second, third}) {
        (void)caught_up.group->on_append(at++, bytes);
    }
    caught_up.group->sync();
    caught_up.group->apply(first, 1);
    caught_up.group->restore_snapshot(snap, 3);
    BOOST_CHECK(caught_up.group->suspect() == regions);
    caught_up.group->release_before(4);
    BOOST_CHECK(caught_up.group->suspect().empty());
    BOOST_CHECK(caught_up.read(40, 9) == leader.read(40, 9));

    // A rebuild's reconcile is not a change: the member that missed it
    // keeps its own marks for whatever it had wrong.
    auto rec = write_cmd(0, 2, 71);
    rec.kind = kh::CommandKind::reconcile;
    rec.epoch = 0;
    rec.attachment_id = 0;
    rec.generation = 0;
    const auto rec_bytes = kh::encode_command(rec);
    (void)leader.group->on_append(4, rec_bytes);
    leader.group->sync();
    leader.group->apply(rec_bytes, 4);
    Replica behind;
    behind.group->set_region_blocks(16);
    (void)behind.group->on_append(1, first);
    behind.group->sync();
    behind.group->apply(first, 1);
    behind.group->restore_snapshot(leader.group->snapshot_state(), 4);
    BOOST_CHECK(behind.group->suspect() == regions);

    // A member restarting from its own snapshot keeps its column.
    Replica own;
    own.group->set_region_blocks(16);
    (void)own.group->on_append(1, first);
    own.group->sync();
    own.group->apply(first, 1);
    const auto own_snap = own.group->snapshot_state();
    own.restart(5);
    own.group->restore_snapshot(own_snap, 1);
    BOOST_CHECK(own.group->suspect().empty());
    BOOST_CHECK(own.read(0, 2) == leader.read(0, 2));
}

// Reported ranges are rebuilt a chunk at a time: only the chunk is gated,
// unwritten runs go as settling zeros with no payload, and the plan says
// when more remains.
BOOST_AUTO_TEST_CASE(reconcile_goes_a_chunk_at_a_time_and_skips_unwritten_blocks,
                     *boost::unit_test::timeout(30)) {
    Replica leader;
    std::uint64_t index = 1;
    for (const auto& c : {write_cmd(4, 2, 81), write_cmd(20, 1, 82)}) {
        const auto bytes = kh::encode_command(c);
        (void)leader.group->on_append(index, bytes);
        leader.group->sync();
        leader.group->apply(bytes, index++);
    }
    const std::array<kh::BlockRange, 1> reported{{{0, 32}}};
    leader.group->add_member_suspect(reported);

    auto plan = leader.group->begin_reconcile(kh::GroupCommand::max_blocks, 16);
    BOOST_REQUIRE(plan.has_value());
    BOOST_CHECK(plan->more);
    BOOST_CHECK_EQUAL(plan->payload_blocks, 2U);  // blocks 4 and 5 only
    bool zero_seen = false;
    for (const auto& c : plan->commands) {
        BOOST_CHECK(c.lba + c.blocks <= 16);
        if (c.kind == kh::CommandKind::zero) {
            BOOST_CHECK((c.flags & kh::command_flags::settles) != 0);
            BOOST_CHECK(c.payload.empty());
            zero_seen = true;
        } else {
            BOOST_CHECK(c.kind == kh::CommandKind::reconcile);
            BOOST_CHECK_EQUAL(c.lba, 4U);
            BOOST_CHECK_EQUAL(c.blocks, 2U);
        }
    }
    BOOST_CHECK(zero_seen);
    BOOST_CHECK(leader.group->read_gate(5, 1).status == S::repairing);
    BOOST_CHECK(leader.group->read_gate(24, 1).status == S::ok);  // not this chunk
    BOOST_CHECK(leader.group->reconcile_queued());

    // The flag is valid only on a zero.
    auto bad = write_cmd(0, 1, 83);
    bad.flags = kh::command_flags::settles;
    BOOST_CHECK(!kh::decode_command(kh::encode_command(bad), bs).has_value());
}

// Raft names members by the host's node id type, which host binaries build
// as text by default; khold's text id for a server is its decimal server id.
BOOST_AUTO_TEST_CASE(server_ids_round_trip_through_both_node_id_kinds) {
    BOOST_CHECK_EQUAL(kh::to_node_id<std::uint64_t>(42), 42U);
    BOOST_CHECK_EQUAL(kh::to_server_id(std::uint64_t{42}), 42U);
    BOOST_CHECK_EQUAL(kh::to_node_id<std::string>(42), "42");
    BOOST_CHECK_EQUAL(kh::to_server_id(std::string{"42"}), 42U);
    BOOST_CHECK_EQUAL(kh::to_server_id(std::string{"18446744073709551615"}),
                      18446744073709551615ULL);
    // Text that is no server id names no khold server.
    BOOST_CHECK_EQUAL(kh::to_server_id(std::string{"aws-ec2:us-east-1:i-0123456789abcdef0"}), 0U);
    BOOST_CHECK_EQUAL(kh::to_server_id(std::string{"42x"}), 0U);
    BOOST_CHECK_EQUAL(kh::to_server_id(std::string{""}), 0U);
    BOOST_CHECK_EQUAL(kh::to_server_id(std::string{"18446744073709551616"}), 0U);
    const auto ids = kh::to_server_ids(std::vector<std::string>{"1", "2", "x"});
    BOOST_CHECK((ids == std::vector<std::uint64_t>{1, 2, 0}));
}
