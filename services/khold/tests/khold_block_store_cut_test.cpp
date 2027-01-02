// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 27c (.kiro/specs/khold-block-service/, design "Phase 2:
// snapshots"): the block store's changed-chunk bitmap and its cuts'
// copy-on-write views.
//
// The unit cases check what each call promises: which changes set a
// chunk's bit, that a cut reads as it stood while later entries change
// the live store, that the log's order and not the call's decides what
// is later, and how cuts survive a reopen, a failure and a full drive.
//
// The crash cases run a fixed workload (tracking on, writes, a cut,
// later writes into the cut's chunks, a zero, a lost record, a sync, a
// second cut) and, for every mutating file operation k, stop the device
// at k, lose power with a random subset of the unsynced operations kept
// (each possibly torn), and reopen. The reopened store must:
//
//   - open, with any cut begin_cut() acknowledged still open and every
//     cut it holds one the workload began;
//   - read every acknowledged cut's pending chunks exactly as they stood
//     at the cut (no bad blocks: the chunks were synced before the cut);
//   - show the changes bit of every chunk whose live content differs
//     from what it held at the last cut (a durable change implies a
//     durable bit);
//   - take new writes and cuts.

#define BOOST_TEST_MODULE khold_block_store_cut_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <vector>

namespace kh = kythira::khold;
namespace sf = kythira::khold::snapshot_format;

namespace {

constexpr std::uint32_t bs = 512;
constexpr std::uint64_t capacity = 200;  // 13 chunks, the last one short
constexpr std::uint64_t chunk = 16;
constexpr const char* drive_dir = "/drive0";
constexpr const char* store_dir = "/drive0/g1.m1";

struct Payload {
    std::vector<std::byte> data;
    std::vector<std::uint32_t> crcs;
};

auto payload(std::size_t blocks, std::uint64_t seed) -> Payload {
    std::mt19937_64 rng{seed};
    Payload p;
    p.data.resize(blocks * bs);
    for (auto& b : p.data) {
        b = static_cast<std::byte>(rng());
    }
    for (std::size_t i = 0; i < blocks; ++i) {
        p.crcs.push_back(ak::crc32c::of(std::span{p.data}.subspan(i * bs, bs)));
    }
    return p;
}

struct Readback {
    std::vector<std::byte> data;
    kh::BlockStore::BadBlocks bad;
};

auto read_live(kh::BlockStore& s, std::uint64_t lba, std::uint64_t blocks) -> Readback {
    Readback r;
    r.data.resize(blocks * bs);
    std::vector<std::uint32_t> crcs(blocks);
    auto got = s.read(lba, r.data, crcs);
    BOOST_REQUIRE(got.has_value());
    r.bad = *got;
    return r;
}

auto read_cut(kh::BlockStore& s, std::uint64_t cut, std::uint64_t lba, std::uint64_t blocks)
    -> Readback {
    Readback r;
    r.data.resize(blocks * bs);
    std::vector<std::uint32_t> crcs(blocks);
    auto got = s.read_frozen(cut, lba, r.data, crcs);
    BOOST_REQUIRE(got.has_value());
    r.bad = *got;
    return r;
}

auto new_store(kh::MemFileLayer& files) -> std::unique_ptr<kh::BlockStore> {
    if (!files.exists(drive_dir)) {
        BOOST_REQUIRE(files.make_dir(drive_dir).has_value());
    }
    auto s = kh::BlockStore::create(files, store_dir, {1, 1, capacity, bs});
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

auto reopen(kh::MemFileLayer& files) -> std::unique_ptr<kh::BlockStore> {
    auto s = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

auto changed_chunks(const kh::BlockStore& s) -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> out;
    for (std::uint64_t c = 0; c < s.chunk_count(); ++c) {
        if (s.changed(c)) {
            out.push_back(c);
        }
    }
    return out;
}

auto write(kh::BlockStore& s, std::uint64_t lba, const Payload& p) -> void {
    BOOST_REQUIRE(s.write(lba, p.data, p.crcs).has_value());
}

using Chunks = std::vector<std::uint64_t>;

}  // namespace

BOOST_AUTO_TEST_CASE(tracking_turns_on_durably_with_all_or_no_chunks,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    {
        auto s = new_store(files);
        BOOST_TEST(!s->tracking());
        BOOST_TEST(s->chunk_blocks() == 1U);
        BOOST_TEST((s->enable_changes(3, true).error() == kh::StoreError::bad_request));
        BOOST_TEST((s->enable_changes(std::uint64_t{1} << 14U, true).error() ==
                    kh::StoreError::bad_request));
        BOOST_TEST(
            (s->begin_cut(1, 5, kh::CutKind::snapshot).error() == kh::StoreError::bad_request));
        BOOST_REQUIRE(s->enable_changes(chunk, true).has_value());
        BOOST_TEST(s->tracking());
        BOOST_TEST(s->chunk_count() == 13U);
        BOOST_TEST(changed_chunks(*s).size() == 13U);
        BOOST_TEST(s->enable_changes(chunk, false).has_value());  // same size: nothing
        BOOST_TEST((s->enable_changes(chunk * 2, false).error() == kh::StoreError::bad_request));
        BOOST_TEST(changed_chunks(*s).size() == 13U);
    }
    files.crash(1);  // durable on return: no sync needed
    {
        auto s = reopen(files);
        BOOST_TEST(s->tracking());
        BOOST_TEST(s->chunk_blocks() == chunk);
        BOOST_TEST(changed_chunks(*s).size() == 13U);
    }
    BOOST_REQUIRE(kh::BlockStore::destroy(files, store_dir).has_value());
    {
        auto s = new_store(files);
        BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
        BOOST_TEST(changed_chunks(*s).empty());
        BOOST_TEST(!s->changed(99));
    }
}

BOOST_AUTO_TEST_CASE(writes_zeros_and_lost_records_change_chunks_hydrate_and_repair_do_not,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    write(*s, 15, payload(2, 1));  // straddles chunks 0 and 1
    BOOST_TEST(changed_chunks(*s) == (Chunks{0, 1}), boost::test_tools::per_element());

    auto h = payload(4, 2);
    BOOST_REQUIRE(s->hydrate(40, h.data, h.crcs).has_value());  // chunk 2
    auto one = payload(1, 3);
    BOOST_REQUIRE(s->repair(64, one.data, one.crcs[0]).has_value());  // chunk 4
    BOOST_TEST(changed_chunks(*s) == (Chunks{0, 1}), boost::test_tools::per_element());

    // A DISCARD over nothing written changes nothing; over the hydrated
    // blocks it changes only their chunk.
    BOOST_REQUIRE(s->zero(96, 64).has_value());
    BOOST_REQUIRE(s->zero(32, 32).has_value());
    BOOST_TEST(changed_chunks(*s) == (Chunks{0, 1, 2}), boost::test_tools::per_element());
    BOOST_REQUIRE(s->mark_lost(199, 1).has_value());  // the short last chunk
    BOOST_TEST(changed_chunks(*s) == (Chunks{0, 1, 2, 12}), boost::test_tools::per_element());

    BOOST_REQUIRE(s->sync().has_value());
    s.reset();
    s = reopen(files);
    BOOST_TEST(changed_chunks(*s) == (Chunks{0, 1, 2, 12}), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(a_cut_reads_as_it_stood_while_later_entries_change_the_store,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    const auto a = payload(32, 10);  // chunks 0 and 1
    const auto b = payload(16, 11);  // chunk 3
    s->set_entry_index(3);
    write(*s, 0, a);
    s->set_entry_index(4);
    write(*s, 48, b);
    BOOST_REQUIRE(s->sync().has_value());

    BOOST_REQUIRE(s->begin_cut(7, 5, kh::CutKind::snapshot).has_value());
    BOOST_TEST(changed_chunks(*s).empty());
    BOOST_TEST((s->cuts() == std::vector<kh::CutInfo>{{7, 5, kh::CutKind::snapshot}}));
    BOOST_TEST(*s->pending_chunks(7) == (Chunks{0, 1, 3}), boost::test_tools::per_element());
    BOOST_REQUIRE(s->begin_cut(7, 5, kh::CutKind::snapshot).has_value());  // seen again
    BOOST_TEST(s->cuts().size() == 1U);

    // Entry 6 overwrites part of chunk 0 and zeroes chunk 3; entry 8
    // marks a block of chunk 1 lost.
    const auto c = payload(4, 12);
    s->set_entry_index(6);
    write(*s, 2, c);
    BOOST_REQUIRE(s->zero(48, 16).has_value());
    s->set_entry_index(8);
    BOOST_REQUIRE(s->mark_lost(20, 1).has_value());
    BOOST_TEST(changed_chunks(*s) == (Chunks{0, 1, 3}), boost::test_tools::per_element());

    auto frozen = read_cut(*s, 7, 0, 32);
    BOOST_TEST(frozen.bad.empty());
    BOOST_TEST(frozen.data == a.data);
    frozen = read_cut(*s, 7, 48, 16);
    BOOST_TEST(frozen.bad.empty());
    BOOST_TEST(frozen.data == b.data);
    // The live store has the later entries.
    auto live = read_live(*s, 2, 4);
    BOOST_TEST(live.data == c.data);
    BOOST_TEST((read_live(*s, 20, 1).bad == kh::BlockStore::BadBlocks{20}));

    // Chunks the cut does not upload are not read through it.
    std::vector<std::byte> out(bs);
    std::vector<std::uint32_t> crcs(1);
    BOOST_TEST((s->read_frozen(7, 32, out, crcs).error() == kh::StoreError::bad_request));
    BOOST_TEST((s->read_frozen(8, 0, out, crcs).error() == kh::StoreError::bad_request));
    BOOST_TEST(*s->physical_bytes() > 2 * 32U * bs);
}

BOOST_AUTO_TEST_CASE(changes_from_entries_before_the_cut_are_the_cuts_own,
                     *boost::unit_test::timeout(30)) {
    // The stripe group stores payloads at append, in log order, so what
    // reaches the store after begin_cut() under an index at or below the
    // cut's is a re-store of an earlier entry (a reconcile rewrite, a
    // restart): it belongs to the cut, and is not copied aside.
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    const auto a = payload(16, 20);
    s->set_entry_index(9);
    write(*s, 0, a);
    BOOST_REQUIRE(s->begin_cut(1, 10, kh::CutKind::snapshot).has_value());
    const auto again = payload(16, 21);
    write(*s, 0, again);  // still entry 9
    BOOST_TEST(read_cut(*s, 1, 0, 16).data == again.data);
    s->set_entry_index(11);
    const auto later = payload(16, 22);
    write(*s, 0, later);
    BOOST_TEST(read_cut(*s, 1, 0, 16).data == again.data);
    BOOST_TEST(read_live(*s, 0, 16).data == later.data);
}

BOOST_AUTO_TEST_CASE(hydrate_copies_for_every_cut_repair_for_none, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    const auto a = payload(8, 30);
    s->set_entry_index(2);
    write(*s, 0, a);  // blocks 8-15 of chunk 0 stay unwritten
    BOOST_REQUIRE(s->begin_cut(1, 3, kh::CutKind::snapshot).has_value());
    s->set_entry_index(1);  // stale: hydrate has no entry and copies anyway
    const auto h = payload(8, 31);
    BOOST_REQUIRE(s->hydrate(8, h.data, h.crcs).has_value());
    auto frozen = read_cut(*s, 1, 0, 16);
    BOOST_TEST(std::ranges::equal(std::span{frozen.data}.first(8 * bs), a.data));
    BOOST_TEST(sf::all_zero(std::span{frozen.data}.subspan(8 * bs)));
    BOOST_TEST(changed_chunks(*s).empty());

    // repair() puts committed content back in a chunk nothing later
    // changed: the cut keeps reading the live, mended block.
    write(*s, 32, payload(4, 32));
    BOOST_REQUIRE(s->begin_cut(2, 4, kh::CutKind::snapshot).has_value());
    const auto fix = payload(1, 33);
    s->set_entry_index(9);
    BOOST_REQUIRE(s->repair(33, fix.data, fix.crcs[0]).has_value());
    BOOST_TEST(read_cut(*s, 2, 33, 1).data == fix.data);
    BOOST_TEST(changed_chunks(*s).empty());
}

BOOST_AUTO_TEST_CASE(a_failed_cut_gives_its_chunks_back_an_ok_one_does_not,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    write(*s, 0, payload(1, 40));
    write(*s, 64, payload(1, 41));
    BOOST_REQUIRE(s->begin_cut(1, 5, kh::CutKind::snapshot).has_value());
    s->set_entry_index(6);
    write(*s, 100, payload(1, 42));
    BOOST_REQUIRE(s->end_cut(1, false).has_value());
    BOOST_TEST(changed_chunks(*s) == (Chunks{0, 4, 6}), boost::test_tools::per_element());
    BOOST_TEST(s->cuts().empty());
    BOOST_REQUIRE(s->end_cut(1, false).has_value());  // closed already

    BOOST_REQUIRE(s->begin_cut(2, 7, kh::CutKind::snapshot).has_value());
    s->set_entry_index(8);
    write(*s, 0, payload(1, 43));
    BOOST_REQUIRE(s->end_cut(2, true).has_value());
    BOOST_TEST(changed_chunks(*s) == (Chunks{0}), boost::test_tools::per_element());
    BOOST_TEST(!files.exists(std::string{store_dir} + "/cut0"));

    // Durable on return, without a sync.
    files.crash(2);
    s = reopen(files);
    BOOST_TEST(s->cuts().empty());
    BOOST_TEST(changed_chunks(*s) == (Chunks{0}), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(a_clone_cut_keeps_every_written_chunk, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    write(*s, 17, payload(1, 50));
    write(*s, 199, payload(1, 51));
    BOOST_REQUIRE(s->begin_cut(1, 3, kh::CutKind::snapshot).has_value());
    BOOST_REQUIRE(s->end_cut(1, true).has_value());
    BOOST_REQUIRE(s->mark_lost(80, 2).has_value());
    // Nothing changed since the last cut but chunk 5, yet a clone needs
    // every chunk that holds anything (lost blocks too: they are not zeros).
    BOOST_REQUIRE(s->begin_cut(2, 4, kh::CutKind::clone).has_value());
    BOOST_TEST(*s->pending_chunks(2) == (Chunks{1, 5, 12}), boost::test_tools::per_element());
    BOOST_TEST((s->cuts().front().kind == kh::CutKind::clone));
    // A chunk unwritten at the cut reads as zeros in the clone's frozen
    // view, even after the guest writes it (task 28d: read_cut serves it).
    s->set_entry_index(5);
    write(*s, 48, payload(16, 52));
    const auto frozen = read_cut(*s, 2, 16, 48);  // chunks 1-3
    BOOST_TEST(frozen.bad.empty());
    const auto first = payload(1, 50);
    BOOST_TEST(std::ranges::equal(std::span{frozen.data}.subspan(bs, bs), first.data));
    BOOST_TEST(std::ranges::all_of(std::span{frozen.data}.subspan(16 * bs),
                                   [](std::byte b) { return b == std::byte{0}; }));
}

BOOST_AUTO_TEST_CASE(cuts_and_their_copies_survive_a_reopen, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    const auto a = payload(16, 60);
    {
        auto s = new_store(files);
        BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
        s->set_entry_index(1);
        write(*s, 16, a);
        BOOST_REQUIRE(s->sync().has_value());
        BOOST_REQUIRE(s->begin_cut(5, 2, kh::CutKind::snapshot).has_value());
        s->set_entry_index(3);
        write(*s, 16, payload(16, 61));
        BOOST_REQUIRE(s->sync().has_value());
    }
    auto s = reopen(files);
    BOOST_TEST((s->cuts() == std::vector<kh::CutInfo>{{5, 2, kh::CutKind::snapshot}}));
    BOOST_TEST(*s->pending_chunks(5) == (Chunks{1}), boost::test_tools::per_element());
    const auto frozen = read_cut(*s, 5, 16, 16);
    BOOST_TEST(frozen.bad.empty());
    BOOST_TEST(frozen.data == a.data);
    BOOST_TEST(changed_chunks(*s) == (Chunks{1}), boost::test_tools::per_element());
}

// Task 28: a cut records which chunks were still to hydrate when it was
// taken, durably, once; later hydration does not change that record, and
// a store not hydrating has none to record.
BOOST_AUTO_TEST_CASE(a_cut_records_the_chunks_still_to_hydrate, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    {
        auto s = new_store(files);
        BOOST_REQUIRE(s->enable_changes(chunk, true).has_value());
        BOOST_REQUIRE(s->begin_cut(1, 2, kh::CutKind::snapshot).has_value());
        BOOST_TEST(!*s->unhydrated_at_cut(1, 0));  // not hydrating: answers at once
        BOOST_REQUIRE(s->capture_cut_hydration(1).has_value());
        BOOST_TEST(!*s->unhydrated_at_cut(1, 0));
        BOOST_REQUIRE(s->end_cut(1, true).has_value());

        const auto chunks = sf::chunk_count(capacity, 4);
        std::vector<std::uint8_t> start(sf::bitmap_bytes(chunks), 0);
        sf::set_bit(start, 2);  // a hole of the source
        BOOST_REQUIRE(s->enable_hydration(chunk, start).has_value());
        BOOST_REQUIRE(s->mark_hydrated(0, chunk).has_value());  // chunk 0 in
        BOOST_REQUIRE(s->begin_cut(2, 5, kh::CutKind::snapshot).has_value());
        // Until the cut entry applies, a hydrating store cannot say.
        BOOST_TEST(!s->unhydrated_at_cut(2, 1).has_value());
        BOOST_REQUIRE(s->capture_cut_hydration(2).has_value());
        BOOST_REQUIRE(s->mark_hydrated(chunk, chunk).has_value());  // chunk 1, after
        BOOST_REQUIRE(s->capture_cut_hydration(2).has_value());     // again: no change
        BOOST_REQUIRE(s->sync().has_value());
        BOOST_TEST(!*s->unhydrated_at_cut(2, 0));
        BOOST_TEST(*s->unhydrated_at_cut(2, 1));  // as at the cut
        BOOST_TEST(!*s->unhydrated_at_cut(2, 2));
        BOOST_TEST(*s->unhydrated_at_cut(2, 3));
        BOOST_TEST(!s->unhydrated_at_cut(2, chunks).has_value());
        BOOST_TEST(!s->unhydrated_at_cut(9, 0).has_value());
    }
    auto s = reopen(files);
    BOOST_TEST(!*s->unhydrated_at_cut(2, 0));
    BOOST_TEST(*s->unhydrated_at_cut(2, 1));
    BOOST_TEST(*s->unhydrated_at_cut(2, 3));
}

// The upload's fill of a chunk still to hydrate at its cut: blocks never
// written take the source's, written ones stay, a hole adds nothing.
BOOST_AUTO_TEST_CASE(unwritten_blocks_take_the_source, *boost::unit_test::timeout(30)) {
    const auto source = payload(4, 80);
    std::vector<std::byte> out(4 * bs, std::byte{0});
    std::vector<std::uint32_t> crcs(4, 0);
    const auto mine = payload(1, 81);
    std::ranges::copy(mine.data, out.begin() + bs);
    crcs[1] = mine.crcs[0];
    BOOST_TEST(kh::any_unwritten(out, crcs));
    BOOST_REQUIRE(kh::fill_unwritten({}, 0, out, crcs));  // a hole: nothing
    BOOST_TEST(crcs[0] == 0U);
    BOOST_REQUIRE(kh::fill_unwritten(source.data, 0, out, crcs));
    BOOST_TEST(std::ranges::equal(std::span{out}.first(bs), std::span{source.data}.first(bs)));
    BOOST_TEST(std::ranges::equal(std::span{out}.subspan(bs, bs), mine.data));
    BOOST_TEST(
        std::ranges::equal(std::span{out}.subspan(2 * bs), std::span{source.data}.subspan(2 * bs)));
    BOOST_TEST(crcs[0] == source.crcs[0]);
    BOOST_TEST(crcs[3] == source.crcs[3]);
    BOOST_TEST(!kh::any_unwritten(out, crcs));
    // Part of a chunk, and a source too short for it.
    std::vector<std::byte> tail(2 * bs, std::byte{0});
    std::vector<std::uint32_t> tail_crcs(2, 0);
    BOOST_REQUIRE(kh::fill_unwritten(source.data, 2, tail, tail_crcs));
    BOOST_TEST(tail_crcs[1] == source.crcs[3]);
    BOOST_TEST(!kh::fill_unwritten(source.data, 3, tail, tail_crcs = {0, 0}));
}

BOOST_AUTO_TEST_CASE(at_most_four_cuts_and_truncated_ones_drop, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    for (std::uint64_t i = 1; i <= 4; ++i) {
        s->set_entry_index(i * 10 - 1);
        write(*s, i * chunk, payload(1, 70 + i));
        BOOST_REQUIRE(s->begin_cut(i, i * 10, kh::CutKind::snapshot).has_value());
    }
    BOOST_TEST((s->begin_cut(5, 50, kh::CutKind::snapshot).error() == kh::StoreError::bad_request));
    BOOST_TEST((s->begin_cut(0, 50, kh::CutKind::snapshot).error() == kh::StoreError::bad_request));
    // The entries at 30 and after were truncated: those cuts give their
    // chunks back; the earlier ones stay.
    BOOST_REQUIRE(s->drop_cuts_from(30).has_value());
    BOOST_TEST(s->cuts().size() == 2U);
    BOOST_TEST(s->cuts().back().cut_id == 2U);
    BOOST_TEST(changed_chunks(*s) == (Chunks{3, 4}), boost::test_tools::per_element());
    // A freed slot is used again.
    BOOST_REQUIRE(s->begin_cut(6, 60, kh::CutKind::snapshot).has_value());
    BOOST_TEST(s->cuts().size() == 3U);
}

BOOST_AUTO_TEST_CASE(a_copy_without_room_ends_its_cut_not_the_write,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_changes(chunk, false).has_value());
    s->set_entry_index(1);
    write(*s, 0, payload(16, 80));
    BOOST_REQUIRE(s->begin_cut(1, 2, kh::CutKind::snapshot).has_value());
    files.add_fault({.path_suffix = "cut0/frozen.data", .op = kh::MemOp::write, .error = ENOSPC});
    s->set_entry_index(3);
    const auto b = payload(16, 81);
    write(*s, 0, b);
    BOOST_TEST(!s->failed());
    BOOST_TEST(s->cuts().empty());
    BOOST_TEST(changed_chunks(*s) == (Chunks{0}), boost::test_tools::per_element());
    BOOST_TEST(read_live(*s, 0, 16).data == b.data);

    // Any other error copying is a store failure, as for the live files.
    files.clear_faults();
    BOOST_REQUIRE(s->begin_cut(2, 4, kh::CutKind::snapshot).has_value());
    files.add_fault({.path_suffix = "cut0/frozen.meta", .op = kh::MemOp::sync, .error = EIO});
    s->set_entry_index(5);
    BOOST_TEST((s->write(0, b.data, b.crcs).error() == kh::StoreError::failed));
    BOOST_TEST(s->failed());
}

// ── crash at every step ──────────────────────────────────────────────────

namespace {

// What the workload acknowledged, and what each chunk held at the last
// cut before the crash (live content to compare with).
struct Record {
    std::vector<std::uint64_t> begun;          // cuts begin_cut() acknowledged
    std::vector<std::uint64_t> ending;         // cuts end_cut() was called for
    std::map<std::uint64_t, Chunks> pending;   // cut -> its pending chunks
    std::map<std::uint64_t, Readback> at_cut;  // cut -> the volume at the cut
    Readback at_last_cut;                      // the volume at the newest begun cut
    bool tracking{false};
};

auto image(kh::BlockStore& s) -> Readback {
    return read_live(s, 0, capacity);
}

// Whether `got`, read at `lba`, matches `want` (the whole volume) there:
// the same bad blocks, and the same bytes in every other block.
auto same(const Readback& got, const Readback& want, std::uint64_t lba) -> bool {
    const auto n = got.data.size() / bs;
    Chunks want_bad;
    for (const auto b : want.bad) {
        if (b >= lba && b < lba + n) {
            want_bad.push_back(b);
        }
    }
    if (got.bad != want_bad) {
        return false;
    }
    for (std::uint64_t i = 0; i < n; ++i) {
        if (std::ranges::find(want_bad, lba + i) != want_bad.end()) {
            continue;
        }
        if (!std::ranges::equal(std::span{got.data}.subspan(i * bs, bs),
                                std::span{want.data}.subspan((lba + i) * bs, bs))) {
            return false;
        }
    }
    return true;
}

// Runs the workload until a call fails (the device stopped).
auto workload(kh::BlockStore& s, Record& rec) -> void {
    const auto step = [&](auto&& ok) { return static_cast<bool>(ok); };
    rec.at_last_cut = image(s);
    if (!step(s.enable_changes(chunk, false))) {
        return;
    }
    rec.tracking = true;
    s.set_entry_index(1);
    const auto a = payload(40, 90);  // chunks 0-2
    if (!step(s.write(4, a.data, a.crcs)) || !step(s.sync())) {
        return;
    }
    const auto cut = [&](std::uint64_t id, std::uint64_t index, kh::CutKind kind) {
        const auto before = image(s);
        if (!step(s.begin_cut(id, index, kind))) {
            return false;
        }
        rec.begun.push_back(id);
        rec.pending[id] = *s.pending_chunks(id);
        rec.at_cut[id] = before;
        rec.at_last_cut = before;
        return true;
    };
    if (!cut(1, 2, kh::CutKind::snapshot)) {
        return;
    }
    s.set_entry_index(3);
    const auto b = payload(20, 91);  // chunks 1-2, over a
    if (!step(s.write(20, b.data, b.crcs)) || !step(s.zero(0, 8)) || !step(s.mark_lost(36, 2))) {
        return;
    }
    const auto c = payload(8, 92);  // chunk 5, untouched by cut 1
    if (!step(s.write(80, c.data, c.crcs)) || !step(s.sync())) {
        return;
    }
    if (!cut(2, 4, kh::CutKind::clone)) {
        return;
    }
    s.set_entry_index(5);
    const auto d = payload(16, 93);  // chunk 5 again
    if (!step(s.write(80, d.data, d.crcs))) {
        return;
    }
    rec.ending.push_back(1);
    if (!step(s.end_cut(1, true))) {
        return;
    }
    step(s.sync());
}

auto check_reopened(kh::MemFileLayer& files, const Record& rec, std::uint64_t k, std::uint64_t seed)
    -> void {
    BOOST_TEST_CONTEXT("crash at op " << k << " seed " << seed) {
        auto opened = kh::BlockStore::open(files, store_dir);
        BOOST_REQUIRE(opened.has_value());
        auto& s = **opened;
        if (rec.tracking) {
            BOOST_REQUIRE(s.tracking());
        }
        if (!s.tracking()) {
            BOOST_TEST(s.cuts().empty());
            return;
        }
        for (const auto& c : s.cuts()) {
            BOOST_TEST((c.cut_id == 1U || c.cut_id == 2U));
        }
        for (const auto id : rec.begun) {
            const bool ended = std::ranges::find(rec.ending, id) != rec.ending.end();
            const auto open = s.cuts();
            const bool held =
                std::ranges::any_of(open, [&](const auto& c) { return c.cut_id == id; });
            if (!ended) {
                BOOST_TEST(held, "cut " << id << " acknowledged but gone");
            }
            if (!held) {
                continue;
            }
            BOOST_TEST(*s.pending_chunks(id) == rec.pending.at(id),
                       boost::test_tools::per_element());
            for (const auto ch : rec.pending.at(id)) {
                const auto lba = ch * chunk;
                const auto n = std::min(chunk, capacity - lba);
                BOOST_TEST(same(read_cut(s, id, lba, n), rec.at_cut.at(id), lba),
                           "cut " << id << " chunk " << ch << " is not as it stood");
            }
        }
        // A chunk whose live content (or readability) moved off what it
        // held at the newest cut must show its changes bit.
        for (std::uint64_t ch = 0; ch < s.chunk_count(); ++ch) {
            const auto lba = ch * chunk;
            const auto n = std::min(chunk, capacity - lba);
            if (!same(read_live(s, lba, n), rec.at_last_cut, lba)) {
                BOOST_TEST(s.changed(ch), "chunk " << ch << " changed without its bit");
            }
        }
        // Takes new work.
        const auto e = payload(1, 99);
        s.set_entry_index(100);
        BOOST_TEST(s.write(0, e.data, e.crcs).has_value());
        BOOST_TEST(s.begin_cut(9, 101, kh::CutKind::snapshot).has_value());
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(crash_at_every_step_keeps_cuts_and_changes, *boost::unit_test::timeout(300)) {
    std::uint64_t total = 0;
    {
        kh::MemFileLayer files;
        auto s = new_store(files);
        const auto start = files.ops();
        Record rec;
        workload(*s, rec);
        BOOST_REQUIRE(s->cuts().size() == 1U);
        total = files.ops() - start;
    }
    BOOST_TEST_MESSAGE("workload: " << total << " mutating operations");
    for (std::uint64_t k = 1; k <= total + 1; ++k) {
        for (std::uint64_t seed = 0; seed < 4; ++seed) {
            kh::MemFileLayer files;
            Record rec;
            {
                auto s = new_store(files);
                files.fail_after(k);
                workload(*s, rec);
            }
            files.crash(k * 131 + seed);
            check_reopened(files, rec, k, seed);
        }
    }
}
