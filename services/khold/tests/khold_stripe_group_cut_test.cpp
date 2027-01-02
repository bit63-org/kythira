// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 27d (.kiro/specs/khold-block-service/, design "Phase 2:
// snapshots", "The cut"): the `cut` and `cut_done` commands and how a
// stripe group keeps cuts through its log.
//
// A data replica opens a cut in its store when the cut's entry is
// appended (payloads are stored at append, in log order, so every later
// entry's change to a pending chunk is copied aside first), and ends it
// when `cut_done` applies. Truncating the cut's entry, a crash that kept
// the cut but lost its entry, and installing a snapshot past its
// `cut_done` all end it as failed, giving its chunks back to `changes`.
// Every member, witness included, keeps the open cuts and the group's
// base (the last completed cut's part) in group snapshots.

#define BOOST_TEST_MODULE khold_stripe_group_cut_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>
#include <kythira/khold/group_command.hpp>
#include <kythira/khold/stripe_group.hpp>

#include "khold_test_layout.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <random>
#include <span>
#include <vector>

namespace kh = kythira::khold;
namespace proto = ak::proto;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint32_t su = 1U << 16U;  // 16 blocks a unit, so 16-block chunks
constexpr std::uint64_t vol_blocks = 1024;
constexpr std::size_t width = 4;
constexpr const char* dir = "/d0/g";

auto write_cmd(std::uint64_t lba, std::size_t n, std::uint64_t s) -> std::vector<std::byte> {
    std::mt19937_64 rng{s};
    kh::GroupCommand c;
    c.kind = kh::CommandKind::write;
    c.lba = lba;
    c.blocks = static_cast<std::uint32_t>(n);
    c.epoch = 1;
    c.attachment_id = khold_test::attachment_id;
    c.generation = khold_test::generation;
    c.payload.resize(n * bs);
    for (auto& b : c.payload) {
        b = static_cast<std::byte>(rng());
    }
    for (std::size_t i = 0; i < n; ++i) {
        c.crcs.push_back(ak::crc32c::of(std::span{c.payload}.subspan(i * bs, bs)));
    }
    return kh::encode_command(c);
}

auto layout_cmd() -> std::vector<std::byte> {
    kh::GroupCommand c;
    c.kind = kh::CommandKind::layout;
    c.epoch = 1;
    c.payload = khold_test::frame(khold_test::layout(1, vol_blocks, bs, su, width));
    return kh::encode_command(c);
}

auto cut_cmd(std::uint64_t id, kh::CutCommandKind kind = kh::CutCommandKind::snapshot)
    -> std::vector<std::byte> {
    return kh::encode_command(kh::cut_command({id, kind}));
}

auto part_of(std::uint8_t v) -> std::array<std::byte, 32> {
    std::array<std::byte, 32> p{};
    p.fill(std::byte{v});
    return p;
}

auto done_cmd(std::uint64_t id, bool ok) -> std::vector<std::byte> {
    return kh::encode_command(kh::cut_done_command(
        {id, ok ? kh::CutOutcome::ok : kh::CutOutcome::failed, ok ? part_of(0xAB) : part_of(0)}));
}

struct Replica {
    kh::MemFileLayer files;
    std::shared_ptr<kh::StripeGroup> group;
    std::uint64_t next{1};

    Replica() {
        BOOST_REQUIRE(files.make_dir("/d0").has_value());
        auto s = kh::BlockStore::create(files, dir,
                                        {khold_test::first_group_id, 1, vol_blocks / width, bs});
        BOOST_REQUIRE(s.has_value());
        group = std::make_shared<kh::StripeGroup>(khold_test::first_group_id, std::move(*s));
        commit(layout_cmd());
    }

    // Appends, syncs and applies one entry; returns its index.
    auto commit(const std::vector<std::byte>& bytes) -> std::uint64_t {
        const auto at = next++;
        (void)group->on_append(at, bytes);
        group->sync();
        group->apply(bytes, at);
        return at;
    }
    auto append(const std::vector<std::byte>& bytes) -> std::uint64_t {
        const auto at = next++;
        (void)group->on_append(at, bytes);
        return at;
    }

    auto reopen() -> void {
        group.reset();
        auto s = kh::BlockStore::open(files, dir);
        BOOST_REQUIRE(s.has_value());
        group = std::make_shared<kh::StripeGroup>(khold_test::first_group_id, std::move(*s));
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(cut_commands_round_trip_and_refuse, *boost::unit_test::timeout(30)) {
    const kh::CutBody cut{7, kh::CutCommandKind::clone};
    const auto c = kh::cut_command(cut);
    auto back = kh::decode_command(kh::encode_command(c), bs);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*kh::cut_body(*back) == cut));
    BOOST_TEST(back->is_cut());
    BOOST_TEST(!back->touches_blocks());
    // A descriptor is the command itself.
    const auto d = kh::describe_command(c);
    BOOST_TEST((*kh::cut_body(*kh::decode_command(kh::encode_command(d), bs)) == cut));

    const kh::CutDoneBody done{7, kh::CutOutcome::ok, part_of(1)};
    BOOST_TEST((*kh::cut_done_body(*kh::decode_command(
                    kh::encode_command(kh::cut_done_command(done)), bs)) == done));

    const auto refuses = [](kh::GroupCommand x) {
        return kh::decode_command(kh::encode_command(x), bs).error() ==
               kh::CommandError::bad_length;
    };
    BOOST_TEST(refuses(kh::cut_command({0, kh::CutCommandKind::snapshot})));  // cut 0
    auto bad = kh::cut_command(cut);
    bad.payload[8] = std::byte{3};  // kind
    BOOST_TEST(refuses(bad));
    bad = kh::cut_command(cut);
    bad.payload[9] = std::byte{1};  // reserved
    BOOST_TEST(refuses(bad));
    bad = kh::cut_command(cut);
    bad.payload.push_back(std::byte{0});
    BOOST_TEST(refuses(bad));
    bad = kh::cut_command(cut);
    bad.blocks = 1;
    BOOST_TEST(refuses(bad));
    bad = kh::cut_command(cut);
    bad.flags = kh::command_flags::restored;
    BOOST_TEST(refuses(bad));
    // ok names a part, failed none.
    BOOST_TEST(refuses(kh::cut_done_command({7, kh::CutOutcome::ok, part_of(0)})));
    BOOST_TEST(refuses(kh::cut_done_command({7, kh::CutOutcome::failed, part_of(1)})));
    auto odd = kh::cut_done_command(done);
    odd.payload[8] = std::byte{9};
    BOOST_TEST(refuses(odd));
}

BOOST_AUTO_TEST_CASE(a_cut_opens_at_append_and_ends_when_done_applies,
                     *boost::unit_test::timeout(30)) {
    Replica r;
    BOOST_TEST(r.group->chunk_changed(0));  // a new volume: everything changed
    r.commit(write_cmd(0, 4, 1));
    const auto at = r.append(cut_cmd(5));
    BOOST_TEST(r.group->holds_cut(5));
    BOOST_TEST(!r.group->chunk_changed(0));    // taken by the cut
    BOOST_TEST(r.group->open_cuts().empty());  // not applied yet
    r.append(write_cmd(0, 1, 2));              // after the cut: copied aside
    BOOST_TEST(r.group->chunk_changed(0));
    r.group->sync();
    r.group->apply(cut_cmd(5), at);
    r.group->apply(write_cmd(0, 1, 2), at + 1);
    const auto open = r.group->open_cuts();
    BOOST_REQUIRE(open.size() == 1U);
    BOOST_TEST(open.at(5).index == at);

    r.commit(done_cmd(5, true));
    BOOST_TEST(!r.group->holds_cut(5));
    BOOST_TEST(r.group->open_cuts().empty());
    BOOST_TEST((r.group->cut_base() == kh::StripeGroup::CutBase{5, part_of(0xAB)}));

    // A failed one leaves the base and gives its chunks back.
    r.commit(write_cmd(32, 1, 3));  // chunk 2
    r.append(cut_cmd(6));
    BOOST_TEST(!r.group->chunk_changed(2));
    r.group->sync();
    r.group->apply(cut_cmd(6), r.next - 1);
    r.commit(done_cmd(6, false));
    BOOST_TEST(r.group->chunk_changed(2));
    BOOST_TEST((r.group->cut_base() == kh::StripeGroup::CutBase{5, part_of(0xAB)}));
}

BOOST_AUTO_TEST_CASE(a_truncated_cut_never_happened, *boost::unit_test::timeout(30)) {
    Replica r;
    r.commit(write_cmd(16, 2, 1));  // chunk 1
    r.commit(cut_cmd(1));
    r.commit(done_cmd(1, true));
    r.commit(write_cmd(48, 1, 2));  // chunk 3
    const auto at = r.append(cut_cmd(2));
    BOOST_TEST(r.group->holds_cut(2));
    BOOST_TEST(!r.group->chunk_changed(3));
    r.group->on_truncate(at);
    BOOST_TEST(!r.group->holds_cut(2));
    BOOST_TEST(r.group->chunk_changed(3));
    BOOST_TEST(!r.group->chunk_changed(1));
    // A new leader's entry over the cut's index replaces it the same way.
    r.next = at;
    r.append(cut_cmd(3));
    r.next = at;
    r.append(write_cmd(48, 1, 4));
    BOOST_TEST(!r.group->holds_cut(3));
}

BOOST_AUTO_TEST_CASE(a_restart_drops_a_cut_whose_entry_the_log_lost,
                     *boost::unit_test::timeout(30)) {
    Replica r;
    r.commit(write_cmd(0, 2, 1));
    std::map<std::uint64_t, std::vector<std::byte>> log;
    const auto kept = r.append(cut_cmd(4));
    log[kept] = r.group->describe(cut_cmd(4));
    const auto lost = r.append(cut_cmd(5));
    r.group->sync();
    // The store holds both; the log kept only the first.
    r.reopen();
    r.group->recover_suspect(log);
    BOOST_TEST(r.group->holds_cut(4));
    BOOST_TEST(!r.group->holds_cut(5));
    (void)lost;
}

BOOST_AUTO_TEST_CASE(group_snapshots_carry_the_base_and_open_cuts, *boost::unit_test::timeout(30)) {
    Replica leader;
    leader.commit(write_cmd(0, 2, 1));
    leader.commit(cut_cmd(1));
    leader.commit(done_cmd(1, true));
    leader.commit(cut_cmd(2));
    const auto snap = leader.group->snapshot_state();

    // A witness keeps the same bookkeeping.
    kh::StripeGroup witness{khold_test::first_group_id, bs};
    witness.restore_snapshot(snap, leader.next - 1);
    BOOST_TEST((witness.cut_base() == kh::StripeGroup::CutBase{1, part_of(0xAB)}));
    BOOST_TEST(witness.open_cuts().size() == 1U);
    BOOST_TEST(witness.open_cuts().contains(2));

    // A member that stored cut 1 but missed its cut_done, and missed cut
    // 2, installs the snapshot: cut 1 ends there as failed (its chunks go
    // back to `changes`), and it cannot upload cut 2.
    Replica behind;
    behind.commit(write_cmd(0, 2, 1));
    behind.append(cut_cmd(1));
    behind.group->sync();
    BOOST_TEST(!behind.group->chunk_changed(0));
    behind.group->restore_snapshot(snap, leader.next - 1);
    BOOST_TEST(!behind.group->holds_cut(1));
    BOOST_TEST(!behind.group->holds_cut(2));
    BOOST_TEST(behind.group->open_cuts().contains(2));
    BOOST_TEST(behind.group->chunk_changed(0));

    // A snapshot from before phase 2 (no trailer) still installs.
    auto old = snap;
    old.resize(old.size() - (8 + 32 + 4 + 17 + 1));
    kh::StripeGroup w2{khold_test::first_group_id, bs};
    w2.restore_snapshot(old, leader.next - 1);
    BOOST_TEST(w2.open_cuts().empty());
    BOOST_TEST((w2.cut_base() == kh::StripeGroup::CutBase{}));
}

// Task 28: a replica that joins a sourced volume mid-copy takes the
// sender's hydration bitmap from the group snapshot. Left with every
// chunk unhydrated, as leader it would fetch chunk 0 from the source
// again, and that hydrate would refill, on every replica, the blocks the
// guest zeroed after the chunk was hydrated.
namespace {

auto sourced_layout_cmd() -> std::vector<std::byte> {
    // Epoch 2: Replica applied an unsourced epoch 1 (same chunk size).
    auto l = khold_test::layout(2, vol_blocks, bs, su, width);
    l.source = proto::LayoutSource{.kind = proto::LayoutSourceKind::snapshot,
                                   .chunk_shift = 16,  // 64 KiB: one stripe unit, 16 blocks
                                   .store_id = 1,
                                   .hydrate_mib_per_s = 64};
    l.source->manifest_name.fill(std::byte{0x5A});
    l.flags |= proto::layout_flags::sourced;
    kh::GroupCommand c;
    c.kind = kh::CommandKind::layout;
    c.epoch = 2;
    c.payload = khold_test::frame(l);
    return kh::encode_command(c);
}

auto hydrate_cmd(std::uint64_t lba, std::size_t n) -> std::vector<std::byte> {
    auto c = kh::decode_command(write_cmd(lba, n, 7), bs).value();
    c.kind = kh::CommandKind::hydrate;
    c.attachment_id = 0;
    c.generation = 0;
    return kh::encode_command(c);
}

auto hydrated_cmd(std::uint64_t lba, std::uint32_t n) -> std::vector<std::byte> {
    kh::GroupCommand c;
    c.kind = kh::CommandKind::hydrated;
    c.lba = lba;
    c.blocks = n;
    return kh::encode_command(c);
}

auto zero_cmd(std::uint64_t lba, std::uint32_t n) -> std::vector<std::byte> {
    kh::GroupCommand c;
    c.kind = kh::CommandKind::zero;
    c.lba = lba;
    c.blocks = n;
    c.epoch = 1;
    c.attachment_id = khold_test::attachment_id;
    c.generation = khold_test::generation;
    return kh::encode_command(c);
}

struct SourcedReplica : Replica {
    SourcedReplica() { commit(sourced_layout_cmd()); }
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_replica_joining_mid_copy_takes_the_hydrated_chunks,
                     *boost::unit_test::timeout(30)) {
    SourcedReplica leader;
    BOOST_REQUIRE(leader.group->hydrating());
    leader.commit(hydrate_cmd(0, 16));
    leader.commit(hydrated_cmd(0, 16));
    leader.commit(zero_cmd(0, 4));  // the guest zeroes part of chunk 0 after
    BOOST_REQUIRE(leader.group->hydrated(0));
    BOOST_REQUIRE(!leader.group->hydrated(1));
    const auto snap = leader.group->snapshot_state();

    SourcedReplica joiner;
    BOOST_REQUIRE(!joiner.group->hydrated(0));
    joiner.group->restore_snapshot(snap, leader.next - 1);
    BOOST_TEST(joiner.group->hydrated(0));
    BOOST_TEST(!joiner.group->hydrated(1));
    BOOST_TEST(joiner.group->unhydrated_chunks() == leader.group->unhydrated_chunks());
    // Chunk 0's blocks are suspect until the leader rebuilds them, so the
    // bit never stands for content this replica does not hold.
    BOOST_TEST(joiner.group->rebuilding_blocks() > 0U);

    // Durable: the bit survives a restart.
    joiner.group->sync();
    joiner.reopen();
    BOOST_TEST(joiner.group->hydrated(0));
    BOOST_TEST(!joiner.group->hydrated(1));

    // A snapshot from before the bitmap (no trailing byte) still installs,
    // with nothing marked.
    auto old = snap;
    // (The column is 256 blocks: 16 chunks, a 2-byte bitmap.)
    old.resize(old.size() - (1 + 1 + 4 + 2));
    SourcedReplica late;
    late.group->restore_snapshot(old, leader.next - 1);
    BOOST_TEST(!late.group->hydrated(0));
}

// Task 28: which chunks a cut finds still to hydrate is decided when its
// entry applies, not when it is stored: a follower stores the cut at
// append, possibly before it has applied a `hydrated` entry that comes
// earlier in the log, and the uploader must see the log's order.
BOOST_AUTO_TEST_CASE(a_cut_sees_hydration_in_log_order, *boost::unit_test::timeout(30)) {
    SourcedReplica r;
    const auto h = r.append(hydrate_cmd(0, 16));
    const auto m = r.append(hydrated_cmd(0, 16));
    const auto cut = r.append(cut_cmd(5));
    r.group->sync();
    BOOST_REQUIRE(r.group->holds_cut(5));
    BOOST_TEST(!r.group->unhydrated_at_cut(5, 0).has_value());  // not applied yet
    r.group->apply(hydrate_cmd(0, 16), h);
    r.group->apply(hydrated_cmd(0, 16), m);
    r.group->apply(cut_cmd(5), cut);
    BOOST_TEST((r.group->unhydrated_at_cut(5, 0) == std::optional<bool>{false}));
    BOOST_TEST((r.group->unhydrated_at_cut(5, 1) == std::optional<bool>{true}));
    // Chunk 1 hydrated after the cut: still to hydrate as the cut saw it.
    r.commit(hydrated_cmd(16, 16));
    BOOST_TEST((r.group->unhydrated_at_cut(5, 1) == std::optional<bool>{true}));
}
