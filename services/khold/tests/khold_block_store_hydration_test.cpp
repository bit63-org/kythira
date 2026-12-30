// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 28b (.kiro/specs/khold-block-service/, design "Phase 2: restore,
// hydration and clones"): the block store's hydration bitmap.
//
// The unit cases check what each call promises: the starting bitmap
// (source holes hydrated), which chunks a read or a zero waits for, that
// only a completing hydrate marks a chunk and never overwrites a guest's
// write, the progress counts, and that a bit is durable only at sync().
//
// The crash case runs a fixed workload (hydration on, a chunk hydrated
// in two entries, a guest write into another chunk before its hydrate, a
// sync, a third chunk) and, for every mutating file operation k, stops
// the device at k, loses power with a random subset of the unsynced
// operations kept (each possibly torn), and reopens. The reopened store
// must open; be hydrating once enable_hydration() returned; hold every
// chunk a returned sync() made hydrated still hydrated; and, the point
// of the ordering, hold the source's content (or the guest's write) in
// every block of every chunk it says is hydrated.

#define BOOST_TEST_MODULE khold_block_store_hydration_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <random>
#include <set>
#include <span>
#include <vector>

namespace kh = kythira::khold;
namespace sf = kythira::khold::snapshot_format;

namespace {

constexpr std::uint32_t bs = 512;
constexpr std::uint64_t capacity = 200;  // 13 chunks, the last one short
constexpr std::uint64_t chunk = 16;
constexpr std::uint64_t chunks = 13;
constexpr const char* drive_dir = "/drive0";
constexpr const char* store_dir = "/drive0/g1.m1";

struct Payload {
    std::vector<std::byte> data;
    std::vector<std::uint32_t> crcs;
};

// Block `b`'s source content (never all zero).
auto source_block(std::uint64_t b) -> std::vector<std::byte> {
    std::mt19937_64 rng{b * 7919U + 1};
    std::vector<std::byte> out(bs);
    for (auto& x : out) {
        x = static_cast<std::byte>(rng() | 1U);
    }
    return out;
}

auto source(std::uint64_t lba, std::uint64_t blocks) -> Payload {
    Payload p;
    for (std::uint64_t i = 0; i < blocks; ++i) {
        const auto b = source_block(lba + i);
        p.data.insert(p.data.end(), b.begin(), b.end());
        p.crcs.push_back(ak::crc32c::of(b));
    }
    return p;
}

auto guest(std::uint64_t blocks, std::uint8_t fill) -> Payload {
    Payload p;
    p.data.assign(blocks * bs, std::byte{fill});
    for (std::uint64_t i = 0; i < blocks; ++i) {
        p.crcs.push_back(ak::crc32c::of(std::span{p.data}.subspan(i * bs, bs)));
    }
    return p;
}

// Chunks 4 and 9 are holes in the source.
auto starting_bits() -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> bits(sf::bitmap_bytes(chunks), 0);
    sf::set_bit(bits, 4);
    sf::set_bit(bits, 9);
    return bits;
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

auto read(kh::BlockStore& s, std::uint64_t lba, std::uint64_t blocks) -> std::vector<std::byte> {
    std::vector<std::byte> out(blocks * bs);
    std::vector<std::uint32_t> crcs(blocks);
    auto bad = s.read(lba, out, crcs);
    BOOST_REQUIRE(bad.has_value());
    BOOST_REQUIRE(bad->empty());
    return out;
}

using Chunks = std::vector<std::uint64_t>;

auto hydrate(kh::BlockStore& s, std::uint64_t lba, std::uint64_t blocks, bool completes)
    -> std::expected<std::uint64_t, kh::StoreError> {
    const auto p = source(lba, blocks);
    auto filled = s.hydrate(lba, p.data, p.crcs);
    if (filled && completes) {
        if (auto m = s.mark_hydrated(lba, blocks); !m) {
            return std::unexpected(m.error());
        }
    }
    return filled;
}

}  // namespace

BOOST_AUTO_TEST_CASE(hydration_starts_with_the_source_holes_and_survives_a_reopen,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    {
        auto s = new_store(files);
        BOOST_TEST(!s->hydrating());
        BOOST_TEST(s->hydrated(3));  // no source: everything is in place
        BOOST_TEST(s->unhydrated_chunks() == 0U);
        // Wrong sizes, a stray bit past the last chunk, a bad chunk size.
        BOOST_TEST((s->enable_hydration(chunk, std::vector<std::uint8_t>(1)).error() ==
                    kh::StoreError::bad_request));
        auto stray = starting_bits();
        stray.back() = 0x80;
        BOOST_TEST((s->enable_hydration(chunk, stray).error() == kh::StoreError::bad_request));
        BOOST_TEST(
            (s->enable_hydration(24, starting_bits()).error() == kh::StoreError::bad_request));
        BOOST_REQUIRE(s->enable_hydration(chunk, starting_bits()).has_value());
        BOOST_TEST(s->hydrating());
        BOOST_TEST(s->hydration_chunk_blocks() == chunk);
        BOOST_TEST(s->unhydrated_chunks() == chunks - 2);
        BOOST_TEST(s->hydrated(4));
        BOOST_TEST(!s->hydrated(3));
        BOOST_TEST(s->source_bytes() == (chunks - 2) * chunk * bs);
        BOOST_TEST(s->hydrated_bytes() == 0U);
        BOOST_TEST(s->next_unhydrated(4).value() == 5U);
    }
    // Durable on return, no sync needed; turning it on again changes
    // nothing, and another chunk size is refused.
    files.crash(7);
    auto s = reopen(files);
    BOOST_REQUIRE(s->hydrating());
    BOOST_TEST(s->unhydrated_chunks() == chunks - 2);
    BOOST_REQUIRE(hydrate(*s, 0, chunk, true).has_value());
    BOOST_REQUIRE(s->sync().has_value());
    BOOST_REQUIRE(s->enable_hydration(chunk, starting_bits()).has_value());
    BOOST_TEST(s->hydrated(0));
    BOOST_TEST((s->enable_hydration(8, std::vector<std::uint8_t>(sf::bitmap_bytes(25))).error() ==
                kh::StoreError::bad_request));
}

BOOST_AUTO_TEST_CASE(reads_wait_for_unwritten_blocks_zeros_for_any_unhydrated_chunk,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_hydration(chunk, starting_bits()).has_value());
    // A guest writes the first half of chunk 1.
    const auto g = guest(8, 0x5A);
    BOOST_REQUIRE(s->write(16, g.data, g.crcs).has_value());
    BOOST_TEST(s->read_waits_for(16, 8).value().empty());  // all written
    BOOST_TEST(s->read_waits_for(16, 9).value() == (Chunks{1}), boost::test_tools::per_element());
    BOOST_TEST(s->read_waits_for(60, 40).value() == (Chunks{3, 5, 6}),
               boost::test_tools::per_element());  // 4 is a hole
    BOOST_TEST(s->read_waits_for(64, 16).value().empty());
    // A zero waits for every unhydrated chunk it touches, written or not.
    BOOST_TEST(s->zero_waits_for(16, 8) == (Chunks{1}), boost::test_tools::per_element());
    BOOST_TEST(s->zero_waits_for(60, 40) == (Chunks{3, 5, 6}), boost::test_tools::per_element());
    BOOST_TEST(s->zero_waits_for(64, 16).empty());
    BOOST_TEST((s->read_waits_for(190, 20).error() == kh::StoreError::bad_request));
    BOOST_TEST(s->zero_waits_for(196, 4) == (Chunks{12}), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(only_a_completing_hydrate_marks_and_a_guest_write_wins,
                     *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    auto s = new_store(files);
    BOOST_REQUIRE(s->enable_hydration(chunk, starting_bits()).has_value());
    const auto g = guest(2, 0x77);
    BOOST_REQUIRE(s->write(36, g.data, g.crcs).has_value());  // chunk 2, blocks 4-5
    // Chunk 2 in two entries; the first does not complete it.
    BOOST_TEST(hydrate(*s, 32, 8, false).value() == 6U);  // the guest's two stay
    BOOST_TEST(!s->hydrated(2));
    BOOST_TEST(hydrate(*s, 40, 8, true).value() == 8U);
    BOOST_TEST(s->hydrated(2));
    BOOST_TEST(s->unhydrated_chunks() == chunks - 3);
    BOOST_TEST(s->hydrated_bytes() == chunk * bs);
    const auto got = read(*s, 32, 16);
    for (std::uint64_t i = 0; i < 16; ++i) {
        const auto want =
            (i == 4 || i == 5) ? std::vector<std::byte>(bs, std::byte{0x77}) : source_block(32 + i);
        BOOST_TEST(std::ranges::equal(std::span{got}.subspan(i * bs, bs), want),
                   "block " << 32 + i);
    }
    BOOST_TEST(s->read_waits_for(32, 16).value().empty());
    BOOST_TEST(s->zero_waits_for(32, 16).empty());
    // One entry spanning two chunks completes both; the short last chunk.
    BOOST_TEST(hydrate(*s, 48, 32, true).has_value());
    BOOST_TEST(s->hydrated(3));
    BOOST_TEST(hydrate(*s, 192, 8, true).has_value());
    BOOST_TEST(s->hydrated(12));
    BOOST_TEST(s->next_unhydrated(0).value() == 0U);
    BOOST_TEST(s->next_unhydrated(3).value() == 5U);
}

BOOST_AUTO_TEST_CASE(a_hydrated_bit_is_durable_only_at_sync, *boost::unit_test::timeout(30)) {
    kh::MemFileLayer files;
    {
        auto s = new_store(files);
        BOOST_REQUIRE(s->enable_hydration(chunk, starting_bits()).has_value());
        BOOST_REQUIRE(hydrate(*s, 0, chunk, true).has_value());
        BOOST_TEST(s->needs_sync());
        BOOST_REQUIRE(s->sync().has_value());
        BOOST_TEST(!s->needs_sync());
        // A completing hydrate that fills nothing (the guest wrote all of
        // it) still has its bit to make durable.
        const auto g = guest(chunk, 0x11);
        BOOST_REQUIRE(s->write(16, g.data, g.crcs).has_value());
        BOOST_REQUIRE(s->sync().has_value());
        BOOST_TEST(hydrate(*s, 16, chunk, true).value() == 0U);
        BOOST_TEST(s->needs_sync());
        BOOST_REQUIRE(s->sync().has_value());
        // Unsynced at the crash: lost.
        BOOST_REQUIRE(hydrate(*s, 32, chunk, true).has_value());
    }
    files.crash(3);
    auto s = reopen(files);
    BOOST_TEST(s->hydrated(0));
    BOOST_TEST(s->hydrated(1));
    BOOST_TEST(!s->hydrated(2));
    BOOST_TEST(s->unhydrated_chunks() == chunks - 4);
}

// ── crash at every step ──────────────────────────────────────────────────

namespace {

struct Record {
    bool hydrating{false};
    std::set<std::uint64_t> synced;  // chunks a returned sync() made hydrated
    std::set<std::uint64_t> guest;   // blocks a guest write may hold
};

auto workload(kh::BlockStore& s, Record& rec) -> void {
    if (!s.enable_hydration(chunk, starting_bits())) {
        return;
    }
    rec.hydrating = true;
    if (!hydrate(s, 0, 10, false) || !hydrate(s, 10, 6, true)) {
        return;
    }
    const auto g = guest(3, 0x42);
    for (std::uint64_t b = 20; b < 23; ++b) {
        rec.guest.insert(b);
    }
    if (!s.write(20, g.data, g.crcs) || !hydrate(s, 16, chunk, true) || !s.sync()) {
        return;
    }
    rec.synced.insert({0, 1});
    if (!hydrate(s, 48, 32, true) || !s.sync()) {
        return;
    }
    rec.synced.insert({3, 4});
}

auto check_reopened(kh::MemFileLayer& files, const Record& rec, std::uint64_t k, std::uint64_t seed)
    -> void {
    BOOST_TEST_CONTEXT("crash at op " << k << " seed " << seed) {
        auto opened = kh::BlockStore::open(files, store_dir);
        BOOST_REQUIRE(opened.has_value());
        auto& s = **opened;
        if (rec.hydrating) {
            BOOST_REQUIRE(s.hydrating());
        }
        if (!s.hydrating()) {
            return;
        }
        for (const auto c : rec.synced) {
            BOOST_TEST(s.hydrated(c), "chunk " << c << " was synced hydrated");
        }
        const auto holes = starting_bits();
        for (std::uint64_t c = 0; c < chunks; ++c) {
            if (!s.hydrated(c) || sf::bit(holes, c)) {
                continue;
            }
            const auto lba = c * chunk;
            const auto n = std::min(chunk, capacity - lba);
            std::vector<std::byte> out(n * bs);
            std::vector<std::uint32_t> crcs(n);
            auto bad = s.read(lba, out, crcs);
            BOOST_REQUIRE(bad.has_value());
            BOOST_TEST(bad->empty(), "chunk " << c << " is hydrated with bad blocks");
            for (std::uint64_t i = 0; i < n; ++i) {
                const auto block = std::span{out}.subspan(i * bs, bs);
                const bool is_source = std::ranges::equal(block, source_block(lba + i));
                const bool is_guest =
                    rec.guest.contains(lba + i) &&
                    std::ranges::all_of(block, [](std::byte x) { return x == std::byte{0x42}; });
                BOOST_TEST((is_source || is_guest),
                           "chunk " << c << " is hydrated without block " << lba + i);
            }
        }
        // Takes new work.
        BOOST_TEST(hydrate(s, 160, chunk, true).has_value());
        BOOST_TEST(s.sync().has_value());
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(crash_at_every_step_keeps_hydrated_chunks_whole,
                     *boost::unit_test::timeout(300)) {
    std::uint64_t total = 0;
    {
        kh::MemFileLayer files;
        auto s = new_store(files);
        const auto start = files.ops();
        Record rec;
        workload(*s, rec);
        BOOST_REQUIRE(rec.synced.size() == 4U);
        total = files.ops() - start;
    }
    BOOST_TEST_MESSAGE("workload: " << total << " mutating operations");
    for (std::uint64_t k = 1; k <= total + 1; ++k) {
        for (std::uint64_t seed = 0; seed < 6; ++seed) {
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
