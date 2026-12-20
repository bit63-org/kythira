// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file chunk_store_test.cpp
/// @brief `chunk_store` and `chunk_refcounts`
///        (.kiro/specs/disk-backed-build-cache/ task 2; Requirements 2.1, 2.5,
///        3.3, 6.7, 6.8 and 10.1).

#define BOOST_TEST_MODULE chunk_store_test
#include <boost/test/unit_test.hpp>

#include <raft/chunk_store.hpp>

#ifdef FIU_ENABLE
#include <fiu-control.h>
#include <fiu.h>
#endif

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

namespace fs = std::filesystem;
using namespace kythira;

namespace {

#ifdef FIU_ENABLE
/// libfiu needs `fiu_init` before any fault point is armed.
struct fiu_init_fixture {
    fiu_init_fixture() { ::fiu_init(0); }
};
BOOST_GLOBAL_FIXTURE(fiu_init_fixture);
#endif

/// A fresh directory per test case, removed afterwards.
struct temp_dir {
    fs::path _path;
    temp_dir() {
        static std::atomic<int> counter{0};
        _path = fs::temp_directory_path() / ("kythira_chunk_store_" + std::to_string(::getpid()) +
                                             "_" + std::to_string(counter.fetch_add(1)));
        fs::remove_all(_path);
        fs::create_directories(_path);
    }
    ~temp_dir() {
        std::error_code ec;
        fs::remove_all(_path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
};

/// Deterministic bytes, distinct per seed.
auto make_bytes(std::size_t size, std::uint32_t seed) -> std::vector<std::byte> {
    std::vector<std::byte> out(size);
    std::uint32_t x = seed * 2654435761U + 1;
    for (auto& b : out) {
        x ^= x << 13U;
        x ^= x >> 17U;
        x ^= x << 5U;
        b = static_cast<std::byte>(x);
    }
    // Make the first bytes carry the seed outright, so that two seeds never
    // produce the same chunk even at size 0..4 (where the generator could).
    for (std::size_t i = 0; i < std::min<std::size_t>(size, 4); ++i) {
        out[i] = static_cast<std::byte>(seed >> (8U * i));
    }
    return out;
}

auto options_for(const fs::path& dir) -> chunk_store_options {
    chunk_store_options o;
    o._data_dir = dir;
    o._pack_threshold_bytes = 1024;
    o._pack_max_bytes = std::size_t{64} * 1024;
    return o;
}

/// Regular files anywhere under `dir`.
auto count_files(const fs::path& dir) -> std::size_t {
    std::size_t n = 0;
    for (const auto& e : fs::recursive_directory_iterator(dir)) {
        n += e.is_regular_file() ? 1 : 0;
    }
    return n;
}

auto pack_files(const fs::path& dir) -> std::vector<fs::path> {
    std::vector<fs::path> out;
    for (const auto& e : fs::directory_iterator(dir / "packs")) {
        const auto name = e.path().filename().string();
        if (name.starts_with("pack.") && !name.ends_with(".dead")) {
            out.push_back(e.path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(hex_round_trip, *boost::unit_test::timeout(10)) {
    const auto sha = sha256_of(make_bytes(10, 1));
    const auto hex = to_hex(sha);
    BOOST_CHECK_EQUAL(hex.size(), 64U);
    BOOST_CHECK(chunk_sha_from_hex(hex) == sha);
    BOOST_CHECK(!chunk_sha_from_hex(hex.substr(1)));
    BOOST_CHECK(!chunk_sha_from_hex(std::string(64, 'g')));
    // Known vector: SHA-256 of the empty string.
    BOOST_CHECK_EQUAL(to_hex(sha256_of({})),
                      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

BOOST_AUTO_TEST_CASE(put_read_remove_loose_and_packed, *boost::unit_test::timeout(30)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    const auto small = make_bytes(100, 1);
    const auto large = make_bytes(4096, 2);
    const auto small_sha = sha256_of(small);
    const auto large_sha = sha256_of(large);

    BOOST_CHECK(store.put(small_sha, small));
    BOOST_CHECK(store.put(large_sha, large));
    // A replayed put is a no-op.
    BOOST_CHECK(!store.put(small_sha, small));
    BOOST_CHECK(!store.put(large_sha, large));

    BOOST_CHECK(store.contains(small_sha));
    BOOST_CHECK(store.contains(large_sha));
    BOOST_CHECK(fs::exists(store.loose_path(large_sha)));
    BOOST_CHECK(!fs::exists(store.loose_path(small_sha)));
    BOOST_CHECK(store.read(small_sha) == small);
    BOOST_CHECK(store.read(large_sha) == large);
    BOOST_CHECK(store.verify(small_sha));
    BOOST_CHECK(store.verify(large_sha));

    auto s = store.stats();
    BOOST_CHECK_EQUAL(s._loose_files, 1U);
    BOOST_CHECK_EQUAL(s._loose_bytes, 4096U);
    BOOST_CHECK_EQUAL(s._packed_chunks, 1U);
    BOOST_CHECK_EQUAL(s._pack_files, 1U);
    BOOST_CHECK_EQUAL(s._pack_bytes, 100U + chunk_store::pack_record_overhead);
    // What it wrote, once each (GitHub issue 942's bytes-written-per-byte-
    // stored figure): the loose chunk, and the pack record with its framing.
    // The replayed puts above wrote nothing.
    BOOST_CHECK_EQUAL(s._bytes_written, 4096U + 100U + chunk_store::pack_record_overhead);

    BOOST_CHECK(store.remove(small_sha));
    BOOST_CHECK(store.remove(large_sha));
    BOOST_CHECK(!store.remove(large_sha));
    BOOST_CHECK(!store.contains(small_sha));
    BOOST_CHECK(!store.contains(large_sha));
    BOOST_CHECK(!store.read(small_sha));
    BOOST_CHECK(!store.verify(large_sha));
    s = store.stats();
    BOOST_CHECK_EQUAL(s._loose_files, 0U);
    BOOST_CHECK_EQUAL(s._packed_chunks, 0U);
    BOOST_CHECK_EQUAL(s._pack_dead_bytes, 100U + chunk_store::pack_record_overhead);
}

BOOST_AUTO_TEST_CASE(threshold_boundary_and_bad_input, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    const auto below = make_bytes(1023, 3);
    const auto at = make_bytes(1024, 4);
    store.put(sha256_of(below), below);
    store.put(sha256_of(at), at);
    BOOST_CHECK(!fs::exists(store.loose_path(sha256_of(below))));
    BOOST_CHECK(fs::exists(store.loose_path(sha256_of(at))));

    // Bytes that do not hash to the name are refused, as is an oversize chunk.
    BOOST_CHECK_THROW(store.put(sha256_of(below), at), std::invalid_argument);
    const std::vector<std::byte> huge(store.options()._max_chunk_bytes + 1);
    BOOST_CHECK_THROW(store.put(sha256_of(huge), huge), std::invalid_argument);

    // An empty chunk is legal (an empty value) and packs.
    const std::vector<std::byte> empty;
    BOOST_CHECK(store.put(sha256_of(empty), empty));
    BOOST_CHECK(store.read(sha256_of(empty)) == empty);
}

BOOST_AUTO_TEST_CASE(state_survives_reopen, *boost::unit_test::timeout(30)) {
    temp_dir dir;
    std::vector<std::vector<std::byte>> values;
    for (std::uint32_t i = 0; i < 20; ++i) {
        values.push_back(make_bytes(i % 2 == 0 ? 200 : 2000, 100 + i));
    }
    {
        chunk_store store(options_for(dir._path));
        for (const auto& v : values) {
            store.put(sha256_of(v), v);
        }
        // Remove a few of each kind; a restart must not bring them back.
        for (std::size_t i = 0; i < 4; ++i) {
            store.remove(sha256_of(values[i]));
        }
    }
    chunk_store store(options_for(dir._path));
    for (std::size_t i = 0; i < values.size(); ++i) {
        const auto got = store.read(sha256_of(values[i]));
        if (i < 4) {
            BOOST_CHECK_MESSAGE(!got, "removed chunk " << i << " came back after reopen");
        } else {
            BOOST_CHECK_MESSAGE(got == values[i], "chunk " << i << " lost on reopen");
        }
    }
    const auto s = store.stats();
    BOOST_CHECK_EQUAL(s._packed_chunks, 8U);
    BOOST_CHECK_EQUAL(s._loose_files, 8U);
    BOOST_CHECK_EQUAL(s._loose_bytes, 8U * 2000U);
    // The two removed packed records are still in the file, counted dead.
    BOOST_CHECK_EQUAL(s._pack_dead_bytes, 2U * (200U + chunk_store::pack_record_overhead));

    std::size_t seen = 0;
    store.for_each_chunk([&](const chunk_sha&, std::uint64_t) { ++seen; });
    BOOST_CHECK_EQUAL(seen, 16U);
}

BOOST_AUTO_TEST_CASE(removed_then_stored_again_in_same_pack, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    const auto v = make_bytes(50, 7);
    const auto sha = sha256_of(v);
    {
        chunk_store store(options_for(dir._path));
        store.put(sha, v);
        store.remove(sha);
        BOOST_CHECK(store.put(sha, v));
    }
    // Two records for the same sha in one pack, the first dead: the dead
    // sidecar names offsets, so the second stays live.
    chunk_store store(options_for(dir._path));
    BOOST_CHECK(store.read(sha) == v);
}

BOOST_AUTO_TEST_CASE(concurrent_put_of_the_same_sha, *boost::unit_test::timeout(60)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    for (const std::size_t size : {std::size_t{100}, std::size_t{100000}}) {
        const auto v = make_bytes(size, static_cast<std::uint32_t>(size));
        const auto sha = sha256_of(v);
        std::atomic<int> created{0};
        std::vector<std::thread> threads;
        threads.reserve(8);
        for (int t = 0; t < 8; ++t) {
            threads.emplace_back([&] {
                for (int i = 0; i < 20; ++i) {
                    created += store.put(sha, v) ? 1 : 0;
                }
            });
        }
        for (auto& t : threads) {
            t.join();
        }
        BOOST_CHECK_EQUAL(created.load(), 1);
        BOOST_CHECK(store.read(sha) == v);
    }
    const auto s = store.stats();
    BOOST_CHECK_EQUAL(s._loose_files, 1U);
    BOOST_CHECK_EQUAL(s._packed_chunks, 1U);
    BOOST_CHECK_EQUAL(s._loose_bytes, 100000U);
    // No temporary file left behind by the writers that lost the race.
    BOOST_CHECK(fs::is_empty(dir._path / "chunks" / "tmp"));
}

BOOST_AUTO_TEST_CASE(leftover_temporary_files_are_wiped_on_open, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    {
        chunk_store store(options_for(dir._path));
    }
    // What a crash between write and rename leaves: bytes under tmp/, no name.
    {
        std::ofstream f(dir._path / "chunks" / "tmp" / "123.456.0", std::ios::binary);
        f << std::string(5000, 'x');
    }
    chunk_store store(options_for(dir._path));
    BOOST_CHECK(fs::is_empty(dir._path / "chunks" / "tmp"));
    BOOST_CHECK_EQUAL(store.stats()._loose_files, 0U);
}

#ifdef FIU_ENABLE
BOOST_AUTO_TEST_CASE(crash_between_write_and_rename_leaves_no_named_chunk,
                     *boost::unit_test::timeout(10)) {
    temp_dir dir;
    const auto v = make_bytes(5000, 9);
    const auto sha = sha256_of(v);
    {
        chunk_store store(options_for(dir._path));
        ::fiu_enable("raft/cache/chunk_store/before_rename", 1, nullptr, 0);
        BOOST_CHECK_THROW(store.put(sha, v), chunk_store_error);
        ::fiu_disable("raft/cache/chunk_store/before_rename");
        BOOST_CHECK(!fs::exists(store.loose_path(sha)));
        BOOST_CHECK(!store.contains(sha));
        // The "crashed" write's bytes are still under tmp/.
        BOOST_CHECK(!fs::is_empty(dir._path / "chunks" / "tmp"));
    }
    chunk_store store(options_for(dir._path));
    BOOST_CHECK(fs::is_empty(dir._path / "chunks" / "tmp"));
    BOOST_CHECK(!store.contains(sha));
    BOOST_CHECK(store.put(sha, v));
    BOOST_CHECK(store.read(sha) == v);
}

BOOST_AUTO_TEST_CASE(write_failure_is_an_error_and_leaves_nothing, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    ::fiu_enable("raft/cache/chunk_store/write", 1, nullptr, 0);
    const auto small = make_bytes(10, 10);
    const auto large = make_bytes(5000, 11);
    BOOST_CHECK_THROW(store.put(sha256_of(small), small), chunk_store_error);
    BOOST_CHECK_THROW(store.put(sha256_of(large), large), chunk_store_error);
    ::fiu_disable("raft/cache/chunk_store/write");
    BOOST_CHECK(!store.contains(sha256_of(small)));
    BOOST_CHECK(!store.contains(sha256_of(large)));
    BOOST_CHECK(fs::is_empty(dir._path / "chunks" / "tmp"));
    // The pack has no partial record for the next append to follow.
    BOOST_CHECK(store.put(sha256_of(small), small));
    BOOST_CHECK(store.read(sha256_of(small)) == small);
}

BOOST_AUTO_TEST_CASE(statvfs_fault_points_zero_one_field, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    ::fiu_enable("raft/cache/statvfs_low_inodes", 1, nullptr, 0);
    auto s = store.space();
    BOOST_CHECK_EQUAL(s._free_inodes, 0U);
    BOOST_CHECK_GT(s._free_bytes, 0U);
    ::fiu_disable("raft/cache/statvfs_low_inodes");
    ::fiu_enable("raft/cache/statvfs_low_bytes", 1, nullptr, 0);
    s = store.space();
    BOOST_CHECK_EQUAL(s._free_bytes, 0U);
    ::fiu_disable("raft/cache/statvfs_low_bytes");
}
#endif

BOOST_AUTO_TEST_CASE(statvfs_probe_reports_bytes_and_inodes, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    const auto s = probe_filesystem_space(dir._path);
    BOOST_CHECK_GT(s._free_bytes, 0U);
    // Some filesystems (btrfs) report no inode limit as f_favail == 0; tmp
    // dirs in CI are ext4/overlay/tmpfs, all of which report a real count.
    BOOST_CHECK_GT(s._free_inodes, 0U);
    BOOST_CHECK_THROW((void)probe_filesystem_space(dir._path / "missing"), chunk_store_error);
}

BOOST_AUTO_TEST_CASE(corrupted_chunks_fail_verify_and_read, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    const auto large = make_bytes(4096, 12);
    const auto small = make_bytes(64, 13);
    store.put(sha256_of(large), large);
    store.put(sha256_of(small), small);

    // Flip one byte of the loose file.
    {
        std::fstream f(store.loose_path(sha256_of(large)),
                       std::ios::in | std::ios::out | std::ios::binary);
        f.seekp(100);
        f.put('\x55');
    }
    BOOST_CHECK(store.contains(sha256_of(large)));
    BOOST_CHECK(!store.verify(sha256_of(large)));
    BOOST_CHECK(!store.read(sha256_of(large)));

    // Flip one byte inside the packed record's body.
    {
        const auto pack = pack_files(dir._path).at(0);
        std::fstream f(pack, std::ios::in | std::ios::out | std::ios::binary);
        f.seekp(static_cast<std::streamoff>(chunk_store::pack_header_bytes + 10));
        f.put('\x55');
    }
    BOOST_CHECK(!store.verify(sha256_of(small)));
    BOOST_CHECK(!store.read(sha256_of(small)));
    BOOST_CHECK_EQUAL(store.stats()._hash_failures, 4U);

    // A truncated loose file fails too.
    fs::resize_file(store.loose_path(sha256_of(large)), 10);
    BOOST_CHECK(!store.verify(sha256_of(large)));
}

// design.md "Hash mismatch on read": drop the chunk and queue a repair. Until
// it is dropped the bad copy counts as present and a put of the good bytes
// does not replace it.
BOOST_AUTO_TEST_CASE(a_corrupt_chunk_is_dropped_so_a_repair_can_store_it,
                     *boost::unit_test::timeout(10)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    const auto large = make_bytes(4096, 14);
    const auto small = make_bytes(64, 15);
    const auto large_sha = sha256_of(large);
    const auto small_sha = sha256_of(small);
    store.put(large_sha, large);
    store.put(small_sha, small);

    // A good or absent chunk is left alone.
    BOOST_CHECK(!store.drop_if_corrupt(large_sha));
    BOOST_CHECK(!store.drop_if_corrupt(sha256_of(make_bytes(10, 16))));
    BOOST_CHECK(store.read(large_sha).has_value());

    auto flip = [](const fs::path& path, std::streamoff at) {
        std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
        f.seekg(at);
        const auto old = static_cast<char>(f.get());
        f.seekp(at);
        f.put(static_cast<char>(old ^ 0x01));
    };
    flip(store.loose_path(large_sha), 100);
    flip(pack_files(dir._path).at(0),
         static_cast<std::streamoff>(chunk_store::pack_header_bytes + 10));
    BOOST_CHECK(!store.read(large_sha));
    BOOST_CHECK(!store.read(small_sha));
    BOOST_CHECK_EQUAL(store.stats()._hash_failures, 2U);

    // The bad copy blocks a repair until it is dropped.
    store.put(large_sha, large);
    BOOST_CHECK(!store.read(large_sha));

    BOOST_CHECK(store.drop_if_corrupt(large_sha));
    BOOST_CHECK(store.drop_if_corrupt(small_sha));
    BOOST_CHECK(!store.contains(large_sha));
    BOOST_CHECK(!store.contains(small_sha));
    // Dropping counts nothing: still the three failed reads.
    BOOST_CHECK_EQUAL(store.stats()._hash_failures, 3U);

    store.put(large_sha, large);
    store.put(small_sha, small);
    BOOST_CHECK(store.read(large_sha) == std::optional(large));
    BOOST_CHECK(store.read(small_sha) == std::optional(small));
    BOOST_CHECK(!store.drop_if_corrupt(large_sha));
}

BOOST_AUTO_TEST_CASE(torn_pack_tail_is_truncated_on_open, *boost::unit_test::timeout(30)) {
    temp_dir dir;
    std::vector<std::vector<std::byte>> values;
    for (std::uint32_t i = 0; i < 3; ++i) {
        values.push_back(make_bytes(300, 20 + i));
    }
    std::uintmax_t good_size = 0;
    {
        chunk_store store(options_for(dir._path));
        for (const auto& v : values) {
            store.put(sha256_of(v), v);
        }
        good_size = fs::file_size(pack_files(dir._path).at(0));
    }
    const auto pack = pack_files(dir._path).at(0);

    // Case 1: a partial header.
    {
        std::ofstream f(pack, std::ios::binary | std::ios::app);
        f << std::string(20, '\x01');
    }
    {
        chunk_store store(options_for(dir._path));
        BOOST_CHECK_EQUAL(fs::file_size(pack), good_size);
        for (const auto& v : values) {
            BOOST_CHECK(store.read(sha256_of(v)) == v);
        }
    }

    // Case 2: a header promising more bytes than were written.
    {
        std::ofstream f(pack, std::ios::binary | std::ios::app);
        f << std::string(32, '\x02');
        f << '\0' << '\0' << '\x03' << '\xE8';  // len 1000
        f << std::string(100, '\x03');
    }
    {
        chunk_store store(options_for(dir._path));
        BOOST_CHECK_EQUAL(fs::file_size(pack), good_size);
    }

    // Case 3: a complete record whose CRC does not match (a torn write that
    // reached the right length with the wrong bytes). Then a new put lands
    // where the torn record was and survives another reopen.
    {
        const auto extra = make_bytes(40, 99);
        std::ofstream f(pack, std::ios::binary | std::ios::app);
        const auto sha = sha256_of(extra);
        f.write(reinterpret_cast<const char*>(sha.data()), 32);
        f << '\0' << '\0' << '\0' << '\x28';
        f.write(reinterpret_cast<const char*>(extra.data()), 40);
        f << "\xde\xad\xbe\xef";
    }
    const auto later = make_bytes(500, 30);
    {
        chunk_store store(options_for(dir._path));
        BOOST_CHECK_EQUAL(fs::file_size(pack), good_size);
        BOOST_CHECK(!store.contains(sha256_of(make_bytes(40, 99))));
        store.put(sha256_of(later), later);
    }
    chunk_store store(options_for(dir._path));
    BOOST_CHECK(store.read(sha256_of(later)) == later);
    for (const auto& v : values) {
        BOOST_CHECK(store.read(sha256_of(v)) == v);
    }
}

namespace {

/// Fill pack 1 to its maximum, then remove most of it, so it is a closed
/// pack below half live. Returns the survivors and the removed values.
struct compaction_setup {
    std::vector<std::vector<std::byte>> _kept;
    std::vector<std::vector<std::byte>> _removed;
};

auto fill_and_hollow_first_pack(chunk_store& store) -> compaction_setup {
    compaction_setup out;
    // 64 KiB packs, 1 KiB threshold: ~110 records of 500 bytes overflow one.
    std::uint32_t seed = 1000;
    while (pack_files(store.data_dir()).size() < 2) {
        auto v = make_bytes(500, seed++);
        store.put(sha256_of(v), v);
        (seed % 4 == 0 ? out._kept : out._removed).push_back(std::move(v));
    }
    // Everything put so far except the last value is in pack 1; the last
    // opened pack 2. Remove three quarters (the `_removed` set) wherever
    // they are.
    for (const auto& v : out._removed) {
        store.remove(sha256_of(v));
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(compaction_rewrites_live_records_and_frees_the_pack,
                     *boost::unit_test::timeout(60)) {
    temp_dir dir;
    compaction_setup setup;
    {
        chunk_store store(options_for(dir._path));
        setup = fill_and_hollow_first_pack(store);
        const auto before = store.stats();
        BOOST_CHECK_EQUAL(before._pack_files, 2U);
        BOOST_CHECK_EQUAL(store.compact(), 1U);
        const auto after = store.stats();
        BOOST_CHECK_EQUAL(after._compactions, 1U);
        BOOST_CHECK(!fs::exists(store.pack_path(1)));
        BOOST_CHECK(!fs::exists(store.dead_path(1)));
        BOOST_CHECK_LT(after._pack_bytes, before._pack_bytes);
        // Nothing left to do: the open pack is never compacted.
        BOOST_CHECK_EQUAL(store.compact(), 0U);
        for (const auto& v : setup._kept) {
            BOOST_CHECK(store.read(sha256_of(v)) == v);
        }
        for (const auto& v : setup._removed) {
            BOOST_CHECK(!store.contains(sha256_of(v)));
        }
    }
    chunk_store store(options_for(dir._path));
    for (const auto& v : setup._kept) {
        BOOST_CHECK(store.read(sha256_of(v)) == v);
    }
    for (const auto& v : setup._removed) {
        BOOST_CHECK(!store.contains(sha256_of(v)));
    }
    BOOST_CHECK_EQUAL(store.stats()._packed_chunks, setup._kept.size());
}

/// A crash after compaction copied the live records and before it unlinked
/// the old pack. Reproduced without libfiu by saving the old pack and its
/// sidecar, compacting, and putting them back, which is the directory the
/// crash leaves.
BOOST_AUTO_TEST_CASE(crash_mid_compaction_loses_and_resurrects_nothing,
                     *boost::unit_test::timeout(60)) {
    temp_dir dir;
    compaction_setup setup;
    const auto saved = dir._path / "saved";
    fs::create_directories(saved);
    {
        chunk_store store(options_for(dir._path));
        setup = fill_and_hollow_first_pack(store);
        fs::copy_file(store.pack_path(1), saved / "pack.1");
        fs::copy_file(store.dead_path(1), saved / "pack.1.dead");
        BOOST_CHECK_EQUAL(store.compact(), 1U);
    }
    fs::copy_file(saved / "pack.1", dir._path / "packs" / "pack.1");
    fs::copy_file(saved / "pack.1.dead", dir._path / "packs" / "pack.1.dead");

    BOOST_REQUIRE(!setup._kept.empty());
    const auto victim = setup._kept.front();
    {
        chunk_store store(options_for(dir._path));
        // No live chunk lost, none of the removed ones back, and each live
        // chunk indexed once even though two packs hold it.
        for (const auto& v : setup._kept) {
            BOOST_CHECK(store.read(sha256_of(v)) == v);
        }
        for (const auto& v : setup._removed) {
            BOOST_CHECK(!store.contains(sha256_of(v)));
        }
        BOOST_CHECK_EQUAL(store.stats()._packed_chunks, setup._kept.size());
        // Removing a duplicated chunk now must stick across a restart.
        BOOST_CHECK(store.remove(sha256_of(victim)));
        // Compaction can finish the interrupted job.
        BOOST_CHECK_GE(store.compact(), 1U);
    }
    chunk_store store(options_for(dir._path));
    BOOST_CHECK(!store.contains(sha256_of(victim)));
    for (std::size_t i = 1; i < setup._kept.size(); ++i) {
        BOOST_CHECK(store.read(sha256_of(setup._kept[i])) == setup._kept[i]);
    }
    for (const auto& v : setup._removed) {
        BOOST_CHECK(!store.contains(sha256_of(v)));
    }
}

#ifdef FIU_ENABLE
BOOST_AUTO_TEST_CASE(injected_crash_before_compaction_unlink, *boost::unit_test::timeout(60)) {
    temp_dir dir;
    compaction_setup setup;
    {
        chunk_store store(options_for(dir._path));
        setup = fill_and_hollow_first_pack(store);
        ::fiu_enable("raft/cache/chunk_store/compact_before_unlink", 1, nullptr, 0);
        BOOST_CHECK_THROW(store.compact(), chunk_store_error);
        ::fiu_disable("raft/cache/chunk_store/compact_before_unlink");
        BOOST_CHECK(fs::exists(store.pack_path(1)));
    }
    chunk_store store(options_for(dir._path));
    for (const auto& v : setup._kept) {
        BOOST_CHECK(store.read(sha256_of(v)) == v);
    }
    for (const auto& v : setup._removed) {
        BOOST_CHECK(!store.contains(sha256_of(v)));
    }
    BOOST_CHECK_EQUAL(store.stats()._packed_chunks, setup._kept.size());
}
#endif

BOOST_AUTO_TEST_CASE(orphan_sidecar_is_deleted_on_open, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    {
        chunk_store store(options_for(dir._path));
    }
    {
        std::ofstream f(dir._path / "packs" / "pack.7.dead", std::ios::binary);
        f << std::string(8, '\0');
    }
    chunk_store store(options_for(dir._path));
    BOOST_CHECK(!fs::exists(dir._path / "packs" / "pack.7.dead"));
}

/// Requirement 6.7: the file count follows the disk budget, not the key
/// count. 100,000 small values must not mean 100,000 inodes.
BOOST_AUTO_TEST_CASE(hundred_thousand_small_puts_create_few_files,
                     *boost::unit_test::timeout(600)) {
    temp_dir dir;
    auto options = options_for(dir._path);
    options._pack_max_bytes = std::size_t{64} * 1024 * 1024;
    chunk_store store(options);
    constexpr std::uint32_t count = 100000;
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto v = make_bytes(64, i);
        store.put(sha256_of(v), v);
    }
    const auto s = store.stats();
    BOOST_CHECK_EQUAL(s._packed_chunks, count);
    BOOST_CHECK_EQUAL(s._loose_files, 0U);
    // 100,000 x 104 bytes is ~10 MB: one pack.
    BOOST_CHECK_EQUAL(s._pack_files, 1U);
    BOOST_CHECK_LE(count_files(dir._path), 4U);
    BOOST_CHECK(store.read(sha256_of(make_bytes(64, 77777))) == make_bytes(64, 77777));
}

BOOST_AUTO_TEST_CASE(refcounts_remove_at_zero, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    chunk_refcounts refs(store);
    const auto v = make_bytes(3000, 40);
    const auto sha = sha256_of(v);

    BOOST_CHECK(refs.put_and_acquire(sha, v));
    BOOST_CHECK(!refs.put_and_acquire(sha, v));
    BOOST_CHECK_EQUAL(refs.count(sha), 2U);
    BOOST_CHECK_EQUAL(refs.acquire(sha), 3U);
    BOOST_CHECK(!refs.release(sha));
    BOOST_CHECK(!refs.release(sha));
    BOOST_CHECK(store.contains(sha));
    BOOST_CHECK(refs.release(sha));
    BOOST_CHECK(!store.contains(sha));
    BOOST_CHECK_EQUAL(refs.size(), 0U);
    BOOST_CHECK_THROW(refs.release(sha), std::logic_error);

    // A reference to a chunk not on disk yet (restored from a snapshot,
    // still to be fetched) releases cleanly.
    const auto absent = sha256_of(make_bytes(10, 41));
    refs.acquire(absent);
    BOOST_CHECK(!refs.release(absent));
}

BOOST_AUTO_TEST_CASE(refcounts_race_between_shards, *boost::unit_test::timeout(60)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    chunk_refcounts refs(store);
    const auto v = make_bytes(5000, 50);
    const auto sha = sha256_of(v);
    // Shard A holds a reference throughout; shards B and C repeatedly take
    // and drop theirs. The chunk must never disappear while A holds it.
    refs.put_and_acquire(sha, v);
    std::atomic<bool> lost{false};
    std::vector<std::thread> threads;
    threads.reserve(2);
    for (int t = 0; t < 2; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 200; ++i) {
                refs.put_and_acquire(sha, v);
                refs.release(sha);
                if (!store.contains(sha)) {
                    lost = true;
                }
            }
        });
    }
    for (auto& t : threads) {
        t.join();
    }
    BOOST_CHECK(!lost.load());
    BOOST_CHECK_EQUAL(refs.count(sha), 1U);
    BOOST_CHECK(refs.release(sha));
    BOOST_CHECK(!store.contains(sha));
}

BOOST_AUTO_TEST_CASE(refcounts_in_bulk_and_forget, *boost::unit_test::timeout(10)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    chunk_refcounts refs(store);
    const auto v = make_bytes(2000, 60);
    const auto sha = sha256_of(v);

    // A caller that has hashed the bytes itself skips the store's check.
    BOOST_CHECK(refs.put_and_acquire(sha, v, true));
    BOOST_CHECK_EQUAL(refs.acquire(sha, 4), 5U);
    BOOST_CHECK(!refs.release(sha, 3));
    BOOST_CHECK_THROW(refs.release(sha, 3), std::logic_error);
    BOOST_CHECK_EQUAL(refs.count(sha), 2U);

    // Forgetting drops the count without deleting the file: a replica going
    // away has not deleted its keys.
    refs.forget(sha, 2);
    BOOST_CHECK_EQUAL(refs.count(sha), 0U);
    BOOST_CHECK(store.contains(sha));
    BOOST_CHECK_THROW(refs.forget(sha), std::logic_error);

    // A referenced chunk whose file went missing is written back.
    refs.acquire(sha);
    BOOST_CHECK(store.remove(sha));
    BOOST_CHECK(refs.put_referenced(sha, v));
    BOOST_CHECK(store.read(sha) == v);
    BOOST_CHECK(!refs.put_referenced(sha, v));
}

// Requirement 2.6: on start, every chunk no replica references goes, loose
// and packed alike, and every referenced one stays.
BOOST_AUTO_TEST_CASE(orphan_collection_keeps_only_referenced_chunks,
                     *boost::unit_test::timeout(30)) {
    temp_dir dir;
    chunk_store store(options_for(dir._path));
    chunk_refcounts refs(store);
    const auto kept_loose = make_bytes(200 * 1024, 70);
    const auto kept_packed = make_bytes(1000, 71);
    const auto orphan_loose = make_bytes(200 * 1024, 72);
    const auto orphan_packed = make_bytes(1000, 73);
    BOOST_CHECK(refs.put_and_acquire(sha256_of(kept_loose), kept_loose));
    BOOST_CHECK(refs.put_and_acquire(sha256_of(kept_packed), kept_packed));
    // Left behind by a crash, or by a replica that went away (`forget`).
    BOOST_CHECK(store.put(sha256_of(orphan_loose), orphan_loose));
    BOOST_CHECK(refs.put_and_acquire(sha256_of(orphan_packed), orphan_packed));
    refs.forget(sha256_of(orphan_packed));

    BOOST_CHECK_EQUAL(refs.collect_orphans(), 2U);
    BOOST_CHECK(store.contains(sha256_of(kept_loose)));
    BOOST_CHECK(store.contains(sha256_of(kept_packed)));
    BOOST_CHECK(!store.contains(sha256_of(orphan_loose)));
    BOOST_CHECK(!store.contains(sha256_of(orphan_packed)));
    BOOST_CHECK_EQUAL(refs.collect_orphans(), 0U);
}

// ---- deferred durability (doc/TODO.md, "Disk mode applies under the node
// mutex") -------------------------------------------------------------------

namespace {

/// Counts the fsyncs a store issues, and on which thread; can stall or fail
/// them.
struct fsync_probe {
    std::atomic<int> _calls{0};
    std::atomic<int> _on_caller{0};
    std::atomic<int> _stall_ms{0};
    std::atomic<bool> _fail{false};
    std::thread::id _caller = std::this_thread::get_id();

    auto hook() {
        return [this](const fs::path&) {
            ++_calls;
            if (std::this_thread::get_id() == _caller) {
                ++_on_caller;
            }
            if (const int ms = _stall_ms.load(); ms > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds{ms});
            }
            if (_fail.load()) {
                throw chunk_store_error("chunk_store: injected fsync failure");
            }
        };
    }
};

auto tmp_entries(const fs::path& dir) -> std::size_t {
    std::size_t n = 0;
    for ([[maybe_unused]] const auto& e : fs::directory_iterator(dir / "chunks" / "tmp")) {
        ++n;
    }
    return n;
}

}  // namespace

// A deferred put returns without an fsync on the caller's thread, however
// long the disk takes, and the chunk is readable straight away. Only
// wait_durable() waits for the fsyncs; a large chunk reaches its final name
// only once it has been fsynced.
BOOST_AUTO_TEST_CASE(deferred_puts_leave_the_fsync_to_the_syncer, *boost::unit_test::timeout(60)) {
    temp_dir dir;
    fsync_probe probe;
    auto opts = options_for(dir._path);
    opts._before_fsync = probe.hook();
    chunk_store store(opts);
    probe._stall_ms = 500;

    const auto loose = make_bytes(200 * 1024, 80);
    const auto packed = make_bytes(500, 81);
    const auto started = std::chrono::steady_clock::now();
    BOOST_CHECK(store.put(sha256_of(loose), loose, chunk_durability::deferred));
    BOOST_CHECK(store.put(sha256_of(packed), packed, chunk_durability::deferred));
    const auto took = std::chrono::steady_clock::now() - started;
    BOOST_CHECK_LT(std::chrono::duration_cast<std::chrono::milliseconds>(took).count(), 250);
    BOOST_CHECK_EQUAL(probe._on_caller.load(), 0);

    BOOST_CHECK(store.contains(sha256_of(loose)));
    BOOST_CHECK(store.read(sha256_of(loose)) == loose);
    BOOST_CHECK(store.verify(sha256_of(loose)));
    BOOST_CHECK(store.chunk_size(sha256_of(loose)) == loose.size());
    BOOST_CHECK(store.read(sha256_of(packed)) == packed);
    // Stored once: a second put of either is a no-op.
    BOOST_CHECK(!store.put(sha256_of(loose), loose, chunk_durability::deferred));
    BOOST_CHECK(!store.put(sha256_of(loose), loose));
    BOOST_CHECK(!store.put(sha256_of(packed), packed, chunk_durability::deferred));
    BOOST_CHECK_EQUAL(store.stats()._loose_files, 1U);

    probe._stall_ms = 0;
    store.wait_durable();
    BOOST_CHECK(fs::exists(store.loose_path(sha256_of(loose))));
    BOOST_CHECK_EQUAL(tmp_entries(dir._path), 0U);
    BOOST_CHECK(store.read(sha256_of(loose)) == loose);
    BOOST_CHECK_EQUAL(store.stats()._loose_files, 1U);
    BOOST_CHECK_EQUAL(probe._on_caller.load(), 0);
}

// A crash before the syncer has run leaves a large chunk only at a temporary
// name, which the next open wipes; never a final name with partial bytes.
// An fsync failure is sticky: wait_durable() and every later put throw it,
// which is what stops apply() (Requirement 2.4).
BOOST_AUTO_TEST_CASE(a_failed_deferred_fsync_is_sticky_and_links_nothing,
                     *boost::unit_test::timeout(60)) {
    temp_dir dir;
    fsync_probe probe;
    const auto loose = make_bytes(200 * 1024, 82);
    {
        auto opts = options_for(dir._path);
        opts._before_fsync = probe.hook();
        chunk_store store(opts);
        probe._fail = true;
        BOOST_CHECK(store.put(sha256_of(loose), loose, chunk_durability::deferred));
        // Still served from its temporary file.
        BOOST_CHECK(store.read(sha256_of(loose)) == loose);
        BOOST_CHECK_THROW(store.wait_durable(), chunk_store_error);
        BOOST_CHECK(!fs::exists(store.loose_path(sha256_of(loose))));
        const auto other = make_bytes(500, 83);
        BOOST_CHECK_THROW(store.put(sha256_of(other), other, chunk_durability::deferred),
                          chunk_store_error);
        BOOST_CHECK_THROW(store.put(sha256_of(other), other), chunk_store_error);
    }
    probe._fail = false;
    chunk_store reopened(options_for(dir._path));
    BOOST_CHECK(!reopened.contains(sha256_of(loose)));
    BOOST_CHECK_EQUAL(tmp_entries(dir._path), 0U);
}

// durable_mark() and durable() split wait_durable() for a caller that must
// not block (the Raft node's automatic snapshot): the mark is taken at once
// however long the fsync in flight takes, durable() says no until the
// writes the mark covers are synced, and an fsync failure throws.
BOOST_AUTO_TEST_CASE(a_durable_mark_is_reached_without_waiting_on_it,
                     *boost::unit_test::timeout(60)) {
    temp_dir dir;
    fsync_probe probe;
    auto opts = options_for(dir._path);
    opts._before_fsync = probe.hook();
    chunk_store store(opts);
    BOOST_CHECK(store.durable(store.durable_mark()));  // nothing deferred yet

    probe._stall_ms = 400;
    const auto loose = make_bytes(200 * 1024, 90);
    BOOST_CHECK(store.put(sha256_of(loose), loose, chunk_durability::deferred));
    const auto started = std::chrono::steady_clock::now();
    const auto mark = store.durable_mark();
    BOOST_CHECK(!store.durable(mark));
    BOOST_CHECK_LT(std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - started)
                       .count(),
                   200);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
    while (!store.durable(mark) && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK(store.durable(mark));
    BOOST_CHECK(fs::exists(store.loose_path(sha256_of(loose))));

    probe._stall_ms = 0;
    probe._fail = true;
    const auto other = make_bytes(200 * 1024, 91);
    BOOST_CHECK(store.put(sha256_of(other), other, chunk_durability::deferred));
    const auto failing = store.durable_mark();
    BOOST_CHECK_THROW(
        {
            while (!store.durable(failing)) {
                std::this_thread::sleep_for(std::chrono::milliseconds{20});
            }
        },
        chunk_store_error);
}

// Removing a chunk the syncer has not linked yet drops its temporary file,
// and the syncer then links nothing for it.
BOOST_AUTO_TEST_CASE(removing_a_staged_chunk_unstages_it, *boost::unit_test::timeout(60)) {
    temp_dir dir;
    fsync_probe probe;
    auto opts = options_for(dir._path);
    opts._before_fsync = probe.hook();
    chunk_store store(opts);
    probe._stall_ms = 300;
    const auto loose = make_bytes(200 * 1024, 84);
    const auto packed = make_bytes(500, 85);
    BOOST_CHECK(store.put(sha256_of(loose), loose, chunk_durability::deferred));
    BOOST_CHECK(store.put(sha256_of(packed), packed, chunk_durability::deferred));
    BOOST_CHECK(store.remove(sha256_of(loose)));
    BOOST_CHECK(store.remove(sha256_of(packed)));
    BOOST_CHECK(!store.contains(sha256_of(loose)));
    BOOST_CHECK(!store.contains(sha256_of(packed)));
    BOOST_CHECK(!store.remove(sha256_of(loose)));
    BOOST_CHECK_EQUAL(store.stats()._loose_files, 0U);
    probe._stall_ms = 0;
    store.wait_durable();
    BOOST_CHECK(!fs::exists(store.loose_path(sha256_of(loose))));
    BOOST_CHECK_EQUAL(tmp_entries(dir._path), 0U);
    BOOST_CHECK_EQUAL(store.stats()._loose_files, 0U);
    BOOST_CHECK_EQUAL(store.stats()._packed_chunks, 0U);
    // And it can be stored again.
    BOOST_CHECK(store.put(sha256_of(loose), loose, chunk_durability::deferred));
    store.wait_durable();
    BOOST_CHECK(store.read(sha256_of(loose)) == loose);
}

// Everything chunk_refcounts writes is deferred, so none of it fsyncs on the
// caller (the state machine's apply(), under the Raft node mutex), and the
// destructor finishes the deferred work: a reopened store has every chunk,
// loose and packed, removals included.
BOOST_AUTO_TEST_CASE(refcount_writes_are_deferred_and_survive_a_clean_close,
                     *boost::unit_test::timeout(60)) {
    temp_dir dir;
    fsync_probe probe;
    std::vector<std::vector<std::byte>> values;
    {
        auto opts = options_for(dir._path);
        opts._before_fsync = probe.hook();
        chunk_store store(opts);
        chunk_refcounts refs(store);
        for (std::uint32_t i = 0; i < 40; ++i) {
            values.push_back(make_bytes(i % 2 == 0 ? 3000 : 400, 90 + i));
            BOOST_CHECK(refs.put_and_acquire(sha256_of(values.back()), values.back()));
        }
        // Drop one of each kind.
        BOOST_CHECK(refs.release(sha256_of(values[0])));
        BOOST_CHECK(refs.release(sha256_of(values[1])));
        BOOST_CHECK(refs.put_if_referenced(sha256_of(values[2]), values[2]));
        BOOST_CHECK_EQUAL(probe._on_caller.load(), 0);
    }
    chunk_store reopened(options_for(dir._path));
    BOOST_CHECK(!reopened.contains(sha256_of(values[0])));
    BOOST_CHECK(!reopened.contains(sha256_of(values[1])));
    for (std::size_t i = 2; i < values.size(); ++i) {
        BOOST_CHECK(reopened.read(sha256_of(values[i])) == values[i]);
    }
    BOOST_CHECK_EQUAL(tmp_entries(dir._path), 0U);
}
