// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 6 (.kiro/specs/khold-block-service/ Requirements 2.4, 4.1, 4.2,
// 4.5, 8.4, 9.3 and 9.4): the block store's behaviour, on the in-memory
// file layer and on the real file system. Never-written blocks read as
// zeros with CRC 0; DISCARD and WRITE_ZEROES free space; no_space is
// decided before a write and only for blocks it would add; I/O errors are
// store failures except a read's EIO, which is one bad block; suspect
// ranges are durable when add_suspect returns; the header survives a torn
// update. Crash consistency is khold_block_store_crash_test.

#define BOOST_TEST_MODULE khold_block_store_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <vector>

namespace kh = kythira::khold;
namespace fmt = kythira::khold::block_store_format;

namespace {

constexpr std::uint32_t small_block = 512;
constexpr std::uint32_t large_block = 4096;
constexpr std::uint64_t test_capacity = 256;
constexpr std::uint64_t test_group = 7;
constexpr std::uint64_t test_member = 3;
constexpr std::uint64_t test_seed = 42;
constexpr const char* store_dir = "/drive0/g7.m3";
constexpr const char* drive_dir = "/drive0";

auto config(std::uint32_t bs, std::uint64_t capacity = test_capacity) -> kh::BlockStoreConfig {
    return {test_group, test_member, capacity, bs};
}

// `blocks` blocks of seeded random bytes and their CRC32Cs.
struct Payload {
    std::vector<std::byte> data;
    std::vector<std::uint32_t> crcs;
};

auto payload(std::uint32_t bs, std::size_t blocks, std::uint64_t seed) -> Payload {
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
    std::vector<std::uint32_t> crcs;
    kh::BlockStore::BadBlocks bad;
};

auto read_all(kh::BlockStore& s, std::uint64_t lba, std::uint64_t blocks) -> Readback {
    Readback r;
    r.data.resize(blocks * s.block_size());
    r.crcs.resize(blocks);
    auto got = s.read(lba, r.data, r.crcs);
    BOOST_REQUIRE(got.has_value());
    r.bad = *got;
    return r;
}

auto mem_store(kh::MemFileLayer& files, std::uint32_t bs, std::uint64_t capacity = test_capacity)
    -> std::unique_ptr<kh::BlockStore> {
    if (!files.exists(drive_dir)) {
        BOOST_REQUIRE(files.make_dir(drive_dir).has_value());
    }
    auto s = kh::BlockStore::create(files, store_dir, config(bs, capacity));
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

auto all_zero(std::span<const std::byte> b) -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

}  // namespace

BOOST_AUTO_TEST_CASE(create_open_and_refuse, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    {
        auto s = mem_store(files, large_block);
        BOOST_CHECK(s->config() == config(large_block));
        BOOST_CHECK_EQUAL(s->written_blocks(), 0U);
        BOOST_CHECK_EQUAL(s->apply_mark(), 0U);
    }
    auto again = kh::BlockStore::create(files, store_dir, config(large_block));
    BOOST_REQUIRE(!again.has_value());
    BOOST_CHECK(again.error() == kh::StoreError::exists);

    auto opened = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(opened.has_value());
    BOOST_CHECK((*opened)->config() == config(large_block));

    constexpr std::uint32_t odd_block = 1024;
    BOOST_CHECK(kh::BlockStore::create(files, "/drive0/x", config(odd_block)).error() ==
                kh::StoreError::bad_request);
    BOOST_CHECK(kh::BlockStore::create(files, "/drive0/y", config(large_block, 0)).error() ==
                kh::StoreError::bad_request);
    BOOST_CHECK(kh::BlockStore::open(files, "/drive0/missing").error() == kh::StoreError::bad_meta);

    BOOST_REQUIRE(kh::BlockStore::destroy(files, store_dir).has_value());
    BOOST_CHECK(!files.exists(store_dir));
}

BOOST_AUTO_TEST_CASE(never_written_reads_zeros_with_crc_zero, *boost::unit_test::timeout(30)) {
    for (const auto bs : {small_block, large_block}) {
        kh::MemFileLayer files;
        auto s = mem_store(files, bs);
        auto r = read_all(*s, 0, test_capacity);
        BOOST_CHECK(r.bad.empty());
        BOOST_CHECK(all_zero(r.data));
        BOOST_CHECK(std::ranges::all_of(r.crcs, [](auto c) { return c == 0; }));
        // Thin: an empty store holds one header slot and nothing else.
        BOOST_CHECK_EQUAL(files.used_pages(), fmt::slot_size / kh::MemFileLayer::page_size);
    }
}

BOOST_AUTO_TEST_CASE(write_read_round_trip, *boost::unit_test::timeout(30)) {
    constexpr std::uint64_t at = 10;
    constexpr std::size_t n = 5;
    for (const auto bs : {small_block, large_block}) {
        kh::MemFileLayer files;
        auto s = mem_store(files, bs);
        auto p = payload(bs, n, test_seed);
        BOOST_REQUIRE(s->write(at, p.data, p.crcs).has_value());
        BOOST_CHECK_EQUAL(s->written_blocks(), n);
        auto r = read_all(*s, at - 1, n + 2);
        BOOST_CHECK(r.bad.empty());
        BOOST_CHECK(all_zero(std::span{r.data}.first(bs)));
        BOOST_CHECK(std::ranges::equal(std::span{r.data}.subspan(bs, n * bs), p.data));
        BOOST_CHECK_EQUAL(r.crcs.front(), 0U);
        BOOST_CHECK(std::ranges::equal(std::span{r.crcs}.subspan(1, n), p.crcs));
        // Overwriting held blocks adds none.
        auto p2 = payload(bs, n, test_seed + 1);
        BOOST_REQUIRE(s->write(at, p2.data, p2.crcs).has_value());
        BOOST_CHECK_EQUAL(s->written_blocks(), n);
        BOOST_REQUIRE(s->sync().has_value());
        // And after a reopen.
        s.reset();
        auto o = kh::BlockStore::open(files, store_dir);
        BOOST_REQUIRE(o.has_value());
        BOOST_CHECK_EQUAL((*o)->written_blocks(), n);
        auto r2 = read_all(**o, at, n);
        BOOST_CHECK(r2.bad.empty());
        BOOST_CHECK(std::ranges::equal(r2.data, p2.data));
    }
}

BOOST_AUTO_TEST_CASE(refuses_bad_requests_without_changing_anything,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    auto p = payload(large_block, 2, test_seed);
    auto bad = p.crcs;
    bad[1] ^= 1U;
    BOOST_CHECK(s->write(0, p.data, bad).error() == kh::StoreError::bad_crc);
    BOOST_CHECK(s->write(test_capacity - 1, p.data, p.crcs).error() == kh::StoreError::bad_request);
    BOOST_CHECK(
        s->write(0, std::span{p.data}.first(large_block - 1), std::span{p.crcs}.first(1)).error() ==
        kh::StoreError::bad_request);
    BOOST_CHECK(s->zero(test_capacity, 1).error() == kh::StoreError::bad_request);
    BOOST_CHECK(s->zero(0, 0).error() == kh::StoreError::bad_request);
    BOOST_CHECK_EQUAL(s->written_blocks(), 0U);
    BOOST_CHECK(!s->failed());
    BOOST_CHECK(all_zero(read_all(*s, 0, 2).data));
}

BOOST_AUTO_TEST_CASE(zero_frees_whole_pages_and_keeps_neighbours, *boost::unit_test::timeout(30)) {
    // 512-byte blocks: eight to a 4 KiB page. Write 32 blocks (4 pages),
    // zero blocks 3..20: block 3..7 is a page's tail (zeroed in place),
    // 8..15 a whole page (freed), 16..20 a page's head.
    constexpr std::uint64_t n = 32;
    constexpr std::uint64_t z_from = 3;
    constexpr std::uint64_t z_count = 18;
    kh::MemFileLayer files;
    auto s = mem_store(files, small_block);
    auto p = payload(small_block, n, test_seed);
    BOOST_REQUIRE(s->write(0, p.data, p.crcs).has_value());
    BOOST_REQUIRE(s->sync().has_value());
    const auto before = files.used_pages();
    BOOST_REQUIRE(s->zero(z_from, z_count).has_value());
    BOOST_CHECK_EQUAL(s->written_blocks(), n - z_count);
    BOOST_CHECK_LT(files.used_pages(), before);
    auto r = read_all(*s, 0, n);
    BOOST_CHECK(r.bad.empty());
    for (std::uint64_t b = 0; b < n; ++b) {
        auto got = std::span{r.data}.subspan(b * small_block, small_block);
        if (b >= z_from && b < z_from + z_count) {
            BOOST_CHECK(all_zero(got));
            BOOST_CHECK_EQUAL(r.crcs[b], 0U);
        } else {
            BOOST_CHECK(
                std::ranges::equal(got, std::span{p.data}.subspan(b * small_block, small_block)));
            BOOST_CHECK_EQUAL(r.crcs[b], p.crcs[b]);
        }
    }
    // Zeroing everything gives the store back its space.
    BOOST_REQUIRE(s->zero(0, test_capacity).has_value());
    BOOST_REQUIRE(s->sync().has_value());
    BOOST_CHECK_EQUAL(s->written_blocks(), 0U);
    BOOST_CHECK(!s->next_written(0)->has_value());
    BOOST_CHECK(all_zero(read_all(*s, 0, test_capacity).data));
}

BOOST_AUTO_TEST_CASE(hydrate_fills_only_unwritten_blocks, *boost::unit_test::timeout(30)) {
    constexpr std::size_t n = 6;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    auto guest = payload(large_block, 2, test_seed);
    BOOST_REQUIRE(s->write(2, guest.data, guest.crcs).has_value());  // blocks 2, 3
    auto source = payload(large_block, n, test_seed + 1);
    auto filled = s->hydrate(0, source.data, source.crcs);
    BOOST_REQUIRE(filled.has_value());
    BOOST_CHECK_EQUAL(*filled, n - 2);
    BOOST_CHECK_EQUAL(s->written_blocks(), n);
    auto r = read_all(*s, 0, n);
    for (std::size_t b = 0; b < n; ++b) {
        const auto& want = (b == 2 || b == 3) ? guest : source;
        const auto off = (b == 2 || b == 3) ? b - 2 : b;
        BOOST_CHECK(
            std::ranges::equal(std::span{r.data}.subspan(b * large_block, large_block),
                               std::span{want.data}.subspan(off * large_block, large_block)));
    }
}

BOOST_AUTO_TEST_CASE(no_space_only_for_blocks_a_write_would_add, *boost::unit_test::timeout(30)) {
    constexpr std::uint64_t held = 4;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    auto p = payload(large_block, held, test_seed);
    BOOST_REQUIRE(s->check_space(0, held).has_value());
    BOOST_REQUIRE(s->write(0, p.data, p.crcs).has_value());
    BOOST_REQUIRE(s->sync().has_value());
    // The drive is now full.
    files.set_capacity(files.used_pages() * kh::MemFileLayer::page_size);
    BOOST_CHECK(s->check_space(0, held).has_value());  // already held
    BOOST_CHECK(s->check_space(held, 1).error() == kh::StoreError::no_space);
    BOOST_CHECK(s->check_space(held - 1, 2).error() == kh::StoreError::no_space);
    // Writes to held blocks go on.
    auto p2 = payload(large_block, held, test_seed + 1);
    BOOST_CHECK(s->write(0, p2.data, p2.crcs).has_value());
    BOOST_CHECK(!s->failed());
    // Room for exactly one more block and its meta page, then a reserve.
    files.set_capacity((files.used_pages() + 2) * kh::MemFileLayer::page_size);
    BOOST_CHECK(s->check_space(held, 1).has_value());
    BOOST_CHECK(s->check_space(held, 2).error() == kh::StoreError::no_space);
    s->set_space_reserve(kh::MemFileLayer::page_size);
    BOOST_CHECK(s->check_space(held, 1).error() == kh::StoreError::no_space);
}

BOOST_AUTO_TEST_CASE(write_and_sync_errors_fail_the_store, *boost::unit_test::timeout(30)) {
    auto p = payload(large_block, 1, test_seed);
    for (const auto op : {kh::MemOp::write, kh::MemOp::sync, kh::MemOp::punch}) {
        for (const std::string file : {"/data", "/meta"}) {
            kh::MemFileLayer files;
            auto s = mem_store(files, large_block);
            BOOST_REQUIRE(s->write(0, p.data, p.crcs).has_value());
            files.add_fault({file, op});
            std::expected<void, kh::StoreError> r;
            switch (op) {
                case kh::MemOp::write:
                    r = s->write(1, p.data, p.crcs);
                    break;
                case kh::MemOp::sync:
                    r = s->sync();
                    break;
                default:
                    r = s->zero(0, 1);
                    break;
            }
            BOOST_REQUIRE(!r.has_value());
            BOOST_CHECK(r.error() == kh::StoreError::failed);
            BOOST_CHECK(s->failed());
            BOOST_CHECK_EQUAL(s->failure(), EIO);
            // Everything is refused from then on, reads included.
            files.clear_faults();
            BOOST_CHECK(s->write(2, p.data, p.crcs).error() == kh::StoreError::failed);
            BOOST_CHECK(s->sync().error() == kh::StoreError::failed);
            std::vector<std::byte> out(large_block);
            std::vector<std::uint32_t> crcs(1);
            BOOST_CHECK(s->read(0, out, crcs).error() == kh::StoreError::failed);
            BOOST_CHECK(s->check_space(0, 1).error() == kh::StoreError::failed);
        }
    }
}

BOOST_AUTO_TEST_CASE(meta_read_error_fails_the_store, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    files.add_fault({"/meta", kh::MemOp::read, fmt::entries_offset, 1});
    std::vector<std::byte> out(large_block);
    std::vector<std::uint32_t> crcs(1);
    BOOST_CHECK(s->read(0, out, crcs).error() == kh::StoreError::failed);
    BOOST_CHECK(s->failed());
}

BOOST_AUTO_TEST_CASE(ensospc_on_a_write_is_a_store_failure, *boost::unit_test::timeout(30)) {
    // check_space is the no_space path; a write that still meets a full
    // device has gone past it, and its blocks may be half written.
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    files.set_capacity(files.used_pages() * kh::MemFileLayer::page_size);
    auto p = payload(large_block, 1, test_seed);
    BOOST_CHECK(s->write(0, p.data, p.crcs).error() == kh::StoreError::failed);
    BOOST_CHECK_EQUAL(s->failure(), ENOSPC);
}

BOOST_AUTO_TEST_CASE(read_eio_is_one_bad_block_and_repair_mends_it,
                     *boost::unit_test::timeout(30)) {
    constexpr std::size_t n = 4;
    constexpr std::uint64_t sick = 2;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    auto p = payload(large_block, n, test_seed);
    BOOST_REQUIRE(s->write(0, p.data, p.crcs).has_value());
    BOOST_REQUIRE(s->sync().has_value());
    files.add_fault({"/data", kh::MemOp::read, sick * large_block, large_block});
    auto r = read_all(*s, 0, n);
    BOOST_CHECK(!s->failed());
    BOOST_REQUIRE_EQUAL(r.bad.size(), 1U);
    BOOST_CHECK_EQUAL(r.bad.front(), sick);
    for (std::uint64_t b = 0; b < n; ++b) {
        if (b != sick) {
            BOOST_CHECK(
                std::ranges::equal(std::span{r.data}.subspan(b * large_block, large_block),
                                   std::span{p.data}.subspan(b * large_block, large_block)));
        }
    }
    // The sector is remapped on rewrite; the repair is durable at once.
    files.clear_faults();
    auto block = std::span{p.data}.subspan(sick * large_block, large_block);
    BOOST_REQUIRE(s->repair(sick, block, p.crcs[sick]).has_value());
    BOOST_CHECK(read_all(*s, 0, n).bad.empty());
}

BOOST_AUTO_TEST_CASE(corrupt_data_is_a_bad_block, *boost::unit_test::timeout(30)) {
    constexpr std::size_t n = 3;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    auto p = payload(large_block, n, test_seed);
    BOOST_REQUIRE(s->write(0, p.data, p.crcs).has_value());
    BOOST_REQUIRE(s->sync().has_value());
    s.reset();
    // Bit rot under the store.
    auto data = files.open(std::filesystem::path{store_dir} / "data", false);
    BOOST_REQUIRE(data.has_value());
    const std::array<std::byte, 1> rot{std::byte{0x5A}};
    BOOST_REQUIRE((*data)->pwrite(large_block + 1, rot).has_value());
    auto o = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o.has_value());
    auto r = read_all(**o, 0, n);
    BOOST_REQUIRE_EQUAL(r.bad.size(), 1U);
    BOOST_CHECK_EQUAL(r.bad.front(), 1U);
}

BOOST_AUTO_TEST_CASE(mark_failed_keeps_the_first_errno, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    s->mark_failed(ENOSPC);  // the log device filled
    s->mark_failed(EIO);
    BOOST_CHECK(s->failed());
    BOOST_CHECK_EQUAL(s->failure(), ENOSPC);
    BOOST_CHECK(s->sync().error() == kh::StoreError::failed);
}

BOOST_AUTO_TEST_CASE(suspect_ranges_are_durable_on_return, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    const std::array<kh::BlockRange, 3> add{{{10, 4}, {14, 2}, {40, 1}}};
    BOOST_REQUIRE(s->add_suspect(add).has_value());
    const std::vector<kh::BlockRange> merged{{10, 6}, {40, 1}};
    BOOST_CHECK(s->suspect() == merged);
    // Power fails at once: the ranges are there.
    files.crash(test_seed);
    auto o = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o.has_value());
    BOOST_CHECK((*o)->suspect() == merged);
    // A clear is lazy: it holds after a sync.
    BOOST_REQUIRE((*o)->clear_suspect({12, 2}).has_value());
    const std::vector<kh::BlockRange> split{{10, 2}, {14, 2}, {40, 1}};
    BOOST_CHECK((*o)->suspect() == split);
    BOOST_REQUIRE((*o)->sync().has_value());
    o->reset();
    auto o2 = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o2.has_value());
    BOOST_CHECK((*o2)->suspect() == split);
    BOOST_CHECK((*o2)->add_suspect(std::array<kh::BlockRange, 1>{{{test_capacity, 1}}}).error() ==
                kh::StoreError::bad_request);
}

BOOST_AUTO_TEST_CASE(suspect_ranges_coalesce_past_the_cap, *boost::unit_test::timeout(60)) {
    // Every other block suspect, far past what a header slot holds: the
    // closest neighbours merge, and the set still covers every range.
    constexpr std::uint64_t capacity = fmt::max_suspect * 4;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block, capacity);
    std::vector<kh::BlockRange> ranges;
    for (std::uint64_t b = 0; b < capacity; b += 2) {
        ranges.push_back({b, 1});
    }
    BOOST_REQUIRE(s->add_suspect(ranges).has_value());
    BOOST_CHECK_LE(s->suspect().size(), fmt::max_suspect);
    for (const auto& r : ranges) {
        BOOST_CHECK(std::ranges::any_of(
            s->suspect(), [&](const auto& x) { return x.lba <= r.lba && r.end() <= x.end(); }));
    }
    s.reset();
    auto o = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o.has_value());
    BOOST_CHECK_LE((*o)->suspect().size(), fmt::max_suspect);
}

BOOST_AUTO_TEST_CASE(unreadable_ranges_persist_inside_the_suspect_ones,
                     *boost::unit_test::timeout(60)) {
    // add_unreadable records ranges suspect and unreadable at once,
    // durably; forget_unreadable and clear_suspect narrow the reason, and
    // the next sync makes that durable. Past max_unreadable a range is
    // only suspect: the reason is never widened.
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block, 4096);
    BOOST_REQUIRE(s->add_unreadable(std::array<kh::BlockRange, 2>{{{10, 4}, {40, 2}}}).has_value());
    BOOST_CHECK((s->unreadable() == std::vector<kh::BlockRange>{{10, 4}, {40, 2}}));
    BOOST_CHECK((s->suspect() == std::vector<kh::BlockRange>{{10, 4}, {40, 2}}));
    s.reset();
    auto o = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o.has_value());
    BOOST_CHECK(((*o)->unreadable() == std::vector<kh::BlockRange>{{10, 4}, {40, 2}}));

    (*o)->forget_unreadable({11, 1});
    BOOST_REQUIRE((*o)->add_suspect(std::array<kh::BlockRange, 1>{{{11, 1}}}).has_value());
    BOOST_REQUIRE((*o)->clear_suspect({40, 2}).has_value());
    BOOST_REQUIRE((*o)->sync().has_value());
    o->reset();
    auto o2 = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o2.has_value());
    BOOST_CHECK(((*o2)->unreadable() == std::vector<kh::BlockRange>{{10, 1}, {12, 2}}));
    BOOST_CHECK(((*o2)->suspect() == std::vector<kh::BlockRange>{{10, 4}}));

    std::vector<kh::BlockRange> many;
    for (std::uint64_t b = 64; b < 64 + (2 * (fmt::max_unreadable + 8)); b += 2) {
        many.push_back({b, 1});
    }
    BOOST_REQUIRE((*o2)->add_unreadable(many).has_value());
    BOOST_CHECK_LE((*o2)->unreadable().size(), fmt::max_unreadable);
    for (const auto& r : many) {
        BOOST_CHECK(std::ranges::any_of(
            (*o2)->suspect(), [&](const auto& x) { return x.lba <= r.lba && r.end() <= x.end(); }));
    }
}

BOOST_AUTO_TEST_CASE(a_header_with_unreadable_outside_suspect_is_refused,
                     *boost::unit_test::timeout(30)) {
    kh::BlockStoreHeader h;
    h.config = config(large_block);
    h.seq = 2;
    h.suspect = {{10, 4}};
    h.unreadable = {{12, 2}};
    auto slot = fmt::encode_header(h);
    auto back = fmt::decode_header(slot);
    BOOST_REQUIRE(back.has_value());
    BOOST_CHECK(*back == h);
    h.unreadable = {{12, 4}};  // runs past the suspect range
    slot = fmt::encode_header(h);
    BOOST_CHECK(!fmt::decode_header(slot).has_value());
}

BOOST_AUTO_TEST_CASE(apply_mark_persists_at_sync, *boost::unit_test::timeout(30)) {
    constexpr std::uint64_t mark = 1234;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    s->set_apply_mark(mark);
    BOOST_REQUIRE(s->sync().has_value());
    files.crash(test_seed);
    auto o = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o.has_value());
    BOOST_CHECK_EQUAL((*o)->apply_mark(), mark);
}

BOOST_AUTO_TEST_CASE(torn_header_falls_back_to_the_other_slot, *boost::unit_test::timeout(30)) {
    constexpr std::uint64_t old_mark = 5;
    constexpr std::uint64_t new_mark = 6;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block);
    s->set_apply_mark(old_mark);
    BOOST_REQUIRE(s->sync().has_value());  // seq 2, slot 0
    s->set_apply_mark(new_mark);
    BOOST_REQUIRE(s->sync().has_value());  // seq 3, slot 1
    s.reset();
    auto meta = files.open(std::filesystem::path{store_dir} / "meta", false);
    BOOST_REQUIRE(meta.has_value());
    const std::array<std::byte, 1> scribble{std::byte{0xFF}};
    BOOST_REQUIRE((*meta)->pwrite(fmt::slot_size + 0x30, scribble).has_value());
    auto o = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o.has_value());
    BOOST_CHECK_EQUAL((*o)->apply_mark(), old_mark);
    // Both slots bad: not a store.
    o->reset();
    BOOST_REQUIRE((*meta)->pwrite(0x30, scribble).has_value());
    BOOST_CHECK(kh::BlockStore::open(files, store_dir).error() == kh::StoreError::bad_meta);
}

BOOST_AUTO_TEST_CASE(next_written_walks_sparse_meta, *boost::unit_test::timeout(60)) {
    // A large column with two islands of data far apart.
    constexpr std::uint64_t capacity = std::uint64_t{1} << 24U;  // 64 GiB of 4 KiB blocks
    constexpr std::uint64_t first = 1000;
    constexpr std::uint64_t second = (std::uint64_t{1} << 23U) + 17;
    kh::MemFileLayer files;
    auto s = mem_store(files, large_block, capacity);
    auto p = payload(large_block, 1, test_seed);
    BOOST_REQUIRE(s->write(first, p.data, p.crcs).has_value());
    BOOST_REQUIRE(s->write(second, p.data, p.crcs).has_value());
    BOOST_CHECK_EQUAL(**s->next_written(0), first);
    BOOST_CHECK_EQUAL(**s->next_written(first + 1), second);
    BOOST_CHECK(!s->next_written(second + 1)->has_value());
    BOOST_CHECK(*s->written(first, 1));
    BOOST_CHECK(!*s->written(first + 1, second - first - 1));
    BOOST_REQUIRE(s->sync().has_value());
    s.reset();
    auto o = kh::BlockStore::open(files, store_dir);
    BOOST_REQUIRE(o.has_value());
    BOOST_CHECK_EQUAL((*o)->written_blocks(), 2U);
}

BOOST_AUTO_TEST_CASE(posix_files_round_trip_and_punch, *boost::unit_test::timeout(60)) {
    constexpr std::size_t n = 64;
    const auto root = std::filesystem::temp_directory_path() /
                      ("khold_block_store_test." + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    kh::PosixFileLayer files;
    const auto dir = root / "g7.m3";
    {
        auto s = kh::BlockStore::create(files, dir, config(large_block));
        BOOST_REQUIRE(s.has_value());
        auto p = payload(large_block, n, test_seed);
        BOOST_REQUIRE((*s)->check_space(0, n).has_value());
        BOOST_REQUIRE((*s)->write(0, p.data, p.crcs).has_value());
        (*s)->set_apply_mark(n);
        BOOST_REQUIRE((*s)->sync().has_value());
        const auto full = *(*s)->physical_bytes();
        BOOST_REQUIRE((*s)->zero(0, n).has_value());
        BOOST_REQUIRE((*s)->sync().has_value());
        // Where the file system punches holes, the space comes back.
        BOOST_CHECK_LE(*(*s)->physical_bytes(), full);
        BOOST_REQUIRE(
            (*s)->write(1, std::span{p.data}.first(large_block), std::span{p.crcs}.first(1))
                .has_value());
        BOOST_REQUIRE((*s)->sync().has_value());
    }
    auto o = kh::BlockStore::open(files, dir);
    BOOST_REQUIRE(o.has_value());
    BOOST_CHECK_EQUAL((*o)->apply_mark(), n);
    BOOST_CHECK_EQUAL((*o)->written_blocks(), 1U);
    auto r = read_all(**o, 0, 2);
    BOOST_CHECK(r.bad.empty());
    BOOST_CHECK(all_zero(std::span{r.data}.first(large_block)));
    BOOST_CHECK_EQUAL(r.crcs[1], payload(large_block, n, test_seed).crcs[0]);
    o->reset();
    BOOST_REQUIRE(kh::BlockStore::destroy(files, dir).has_value());
    std::filesystem::remove_all(root);
}
