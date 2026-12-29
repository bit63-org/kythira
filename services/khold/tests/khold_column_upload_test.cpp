// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 27e (.kiro/specs/khold-block-service/ Requirement 17.1, design
// "Phase 2: snapshots", "Upload"): one group's column upload against an
// in-memory object store.
//
//  1. A first cut stores every written pending chunk under its digest,
//     leaves never-written chunks as holes, and writes a part that names
//     them in column order.
//  2. A later cut takes the chunks it did not change from the base part,
//     re-sends only what the store lacks (a HEAD finds the rest), and its
//     part agrees with a full upload of the same content.
//  3. A base part that is missing, altered or for another column, a bad or
//     lost frozen block, a stop request, and a store that keeps failing
//     each fail the upload without writing a part; a store failure a
//     retry fixes does not.

#define BOOST_TEST_MODULE khold_column_upload_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/node/column_upload.hpp>
#include <kythira/khold/node/snapshot_stores.hpp>

#include "khold_memory_object_store.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <set>
#include <span>
#include <stop_token>
#include <string>
#include <vector>

namespace kh = kythira::khold;
namespace objstore = ak::objstore;
namespace proto = ak::proto;

namespace {

constexpr std::uint64_t volume = 0x51;
constexpr std::uint64_t lineage = 0xA11CE;
constexpr std::string_view prefix = "snaps";

// 1000 4 KiB blocks over 2 groups, SU 64 KiB: 16-block chunks, 63 volume
// chunks (the last 8 blocks); group 0 holds 32 of them, its last short.
auto geometry() -> kh::SnapshotGeometry {
    return kh::SnapshotGeometry::make(1000, proto::block_size_4096, 64U * 1024U, 2, 16).value();
}

// A group column: written blocks by column LBA (a fill byte each), the
// rest never written; `bad` blocks read as bad.
struct Column {
    std::map<std::uint64_t, std::uint8_t> blocks;
    std::set<std::uint64_t> bad;

    auto write_chunk(std::uint64_t c, std::uint8_t fill, std::uint64_t n = 16) -> void {
        for (std::uint64_t i = 0; i < n; ++i) {
            blocks[(c * 16) + i] = fill;
        }
    }
    [[nodiscard]] auto reader() const -> kh::ReadFrozen {
        return [this](std::uint64_t lba, std::span<std::byte> out,
                      std::span<std::uint32_t> crcs) -> std::expected<bool, kh::UploadError> {
            bool clean = true;
            for (std::size_t i = 0; i < crcs.size(); ++i) {
                const auto at = lba + i;
                auto block = out.subspan(i * 4096, 4096);
                if (bad.contains(at)) {
                    clean = false;
                }
                if (const auto it = blocks.find(at); it != blocks.end()) {
                    std::ranges::fill(block, std::byte{it->second});
                    crcs[i] = 0x1000U + it->second;  // any non-zero CRC
                } else {
                    std::ranges::fill(block, std::byte{0});
                    crcs[i] = 0;
                }
            }
            return clean;
        };
    }
};

auto job(std::uint64_t cut, std::vector<std::uint64_t> pending, std::uint64_t base_cut = 0,
         kh::ChunkDigest base_part = {}) -> kh::ColumnUploadJob {
    return {.geometry = geometry(),
            .group = 0,
            .volume_id = volume,
            .lineage_id = lineage,
            .cut_id = cut,
            .base_cut = base_cut,
            .base_part = base_part,
            .pending = std::move(pending),
            .prefix = std::string(prefix)};
}

auto all_chunks() -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> v(geometry().column_chunks(0));
    for (std::size_t i = 0; i < v.size(); ++i) {
        v[i] = i;
    }
    return v;
}

auto run(const kh::ColumnUploadJob& j, khold_test::MemoryStore& store, const Column& col,
         const std::stop_token& stop = {}) {
    return kh::upload_column(j, store, col.reader(), {}, stop);
}

auto stored_part(khold_test::MemoryStore& store, std::uint64_t cut) -> kh::ColumnPart {
    const auto key = kh::part_key(prefix, lineage, volume, cut, 0);
    BOOST_REQUIRE(store.objects.contains(key));
    auto p = kh::decode_part(store.objects.at(key));
    BOOST_REQUIRE(p.has_value());
    return *p;
}

auto chunk_bytes(std::uint8_t fill, std::size_t blocks = 16) -> std::vector<std::byte> {
    return std::vector<std::byte>(blocks * 4096, std::byte{fill});
}

auto sha(std::span<const std::byte> b) -> kh::ChunkDigest {
    return objstore::sha256_digest(b).value();
}

auto chunk_object(std::uint8_t fill, std::size_t blocks = 16) -> std::string {
    return objstore::chunk_key(objstore::lineage_chunks_prefix(prefix, lineage),
                               objstore::image_name_hex(sha(chunk_bytes(fill, blocks))));
}

}  // namespace

BOOST_AUTO_TEST_SUITE(khold_column_upload)

BOOST_AUTO_TEST_CASE(part_keys_sit_beside_the_lineage_chunks) {
    BOOST_TEST(kh::part_key("snaps", 0xA11CE, 0x51, 9, 3) ==
               "snaps/lineage-00000000000a11ce/parts/0000000000000051/0000000000000009/0003");
    BOOST_TEST(kh::part_key("", 1, 2, 3, 4) ==
               "lineage-0000000000000001/parts/0000000000000002/0000000000000003/0004");
    BOOST_TEST(objstore::lineage_chunks_prefix("snaps", 0xA11CE) ==
               "snaps/lineage-00000000000a11ce/chunks");
}

BOOST_AUTO_TEST_CASE(a_first_cut_stores_written_chunks_and_names_holes) {
    khold_test::MemoryStore store;
    Column col;
    col.write_chunk(0, 0x11);
    col.write_chunk(2, 0x22);
    col.write_chunk(31, 0x33, 8);   // the column's last chunk is 8 blocks
    col.blocks[5 * 16 + 3] = 0x44;  // one block of chunk 5
    const auto r = run(job(7, all_chunks()), store, col);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(r->progress.chunks_done == 32U);
    BOOST_TEST(r->progress.chunks_total == 32U);

    const auto p = stored_part(store, 7);
    BOOST_TEST(p.chunks.size() == 32U);
    BOOST_TEST(p.cut_id == 7U);
    BOOST_TEST((p.chunks[0] == sha(chunk_bytes(0x11))));
    BOOST_TEST((p.chunks[2] == sha(chunk_bytes(0x22))));
    BOOST_TEST((p.chunks[31] == sha(chunk_bytes(0x33, 8))));
    auto five = chunk_bytes(0, 16);
    std::fill_n(five.begin() + (3 * 4096), 4096, std::byte{0x44});
    BOOST_TEST((p.chunks[5] == sha(five)));
    BOOST_TEST(kh::ColumnPart::is_hole(p.chunks[1]));
    BOOST_TEST(kh::ColumnPart::is_hole(p.chunks[29]));
    // Every named chunk is stored under its digest, nothing else.
    BOOST_TEST(store.objects.contains(chunk_object(0x11)));
    BOOST_TEST(store.objects.contains(chunk_object(0x33, 8)));
    BOOST_TEST(store.objects.size() == 5U);  // 4 chunks + the part
    BOOST_TEST(r->progress.bytes_uploaded == (16U + 16U + 8U + 16U) * 4096U);
    // The result names the part as stored.
    BOOST_TEST((r->part == sha(store.objects.at(kh::part_key(prefix, lineage, volume, 7, 0)))));
}

BOOST_AUTO_TEST_CASE(a_later_cut_takes_unchanged_chunks_from_its_base) {
    khold_test::MemoryStore store;
    Column col;
    col.write_chunk(0, 0x11);
    col.write_chunk(2, 0x22);
    const auto first = run(job(7, all_chunks()), store, col);
    BOOST_REQUIRE(first.has_value());

    // Chunk 2 changes, chunk 4 is written for the first time, chunk 9 is
    // written with content another chunk already has.
    col.write_chunk(2, 0x55);
    col.write_chunk(4, 0x66);
    col.write_chunk(9, 0x11);
    store.puts.clear();
    const auto second = run(job(8, {2, 4, 9}, 7, first->part), store, col);
    BOOST_REQUIRE(second.has_value());
    BOOST_TEST(second->progress.chunks_total == 3U);
    BOOST_TEST(second->progress.bytes_uploaded == 2U * 16U * 4096U);  // 9 was there
    BOOST_TEST(store.puts.size() == 3U);                              // two chunks and the part

    // The part is exactly what a full upload of the same content writes.
    khold_test::MemoryStore fresh;
    const auto full = run(job(8, all_chunks()), fresh, col);
    BOOST_REQUIRE(full.has_value());
    BOOST_TEST((second->part == full->part));
    const auto p = stored_part(store, 8);
    BOOST_TEST((p.chunks[0] == sha(chunk_bytes(0x11))));
    BOOST_TEST((p.chunks[2] == sha(chunk_bytes(0x55))));
    BOOST_TEST((p.chunks[9] == p.chunks[0]));
    // The base's own part is untouched.
    BOOST_TEST((stored_part(store, 7).chunks[2] == sha(chunk_bytes(0x22))));
}

BOOST_AUTO_TEST_CASE(a_new_leader_uploading_again_sends_nothing_twice) {
    khold_test::MemoryStore store;
    Column col;
    col.write_chunk(0, 0x11);
    col.write_chunk(1, 0x12);
    BOOST_REQUIRE(run(job(7, all_chunks()), store, col).has_value());
    const auto again = run(job(7, all_chunks()), store, col);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST(again->progress.bytes_uploaded == 0U);
}

BOOST_AUTO_TEST_CASE(a_bad_base_fails_the_upload) {
    Column col;
    col.write_chunk(0, 0x11);
    {
        khold_test::MemoryStore store;
        kh::ChunkDigest some{};
        some[0] = std::byte{1};
        const auto r = run(job(8, {0}, 7, some), store, col);
        BOOST_REQUIRE(!r.has_value());
        BOOST_TEST((r.error() == kh::UploadError::base_missing));
    }
    {
        khold_test::MemoryStore store;
        const auto first = run(job(7, all_chunks()), store, col);
        BOOST_REQUIRE(first.has_value());
        auto& bytes = store.objects.at(kh::part_key(prefix, lineage, volume, 7, 0));
        bytes.back() ^= std::byte{1};  // no longer the digest the log names
        const auto r = run(job(8, {0}, 7, first->part), store, col);
        BOOST_REQUIRE(!r.has_value());
        BOOST_TEST((r.error() == kh::UploadError::base_corrupt));
        BOOST_TEST(!store.objects.contains(kh::part_key(prefix, lineage, volume, 8, 0)));
    }
    {
        // A part that matches its digest but is another cut's.
        khold_test::MemoryStore store;
        const auto first = run(job(7, all_chunks()), store, col);
        BOOST_REQUIRE(first.has_value());
        store.objects[kh::part_key(prefix, lineage, volume, 6, 0)] =
            store.objects.at(kh::part_key(prefix, lineage, volume, 7, 0));
        const auto r = run(job(8, {0}, 6, first->part), store, col);
        BOOST_REQUIRE(!r.has_value());
        BOOST_TEST((r.error() == kh::UploadError::base_corrupt));
    }
}

BOOST_AUTO_TEST_CASE(a_bad_frozen_block_fails_the_upload) {
    khold_test::MemoryStore store;
    Column col;
    col.write_chunk(3, 0x11);
    col.bad.insert((3 * 16) + 7);
    const auto r = run(job(7, all_chunks()), store, col);
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error() == kh::UploadError::lost_block));
    BOOST_TEST(!store.objects.contains(kh::part_key(prefix, lineage, volume, 7, 0)));
}

BOOST_AUTO_TEST_CASE(stopping_and_store_failures) {
    Column col;
    col.write_chunk(0, 0x11);
    {
        khold_test::MemoryStore store;
        std::stop_source stop;
        stop.request_stop();
        const auto r = run(job(7, all_chunks()), store, col, stop.get_token());
        BOOST_REQUIRE(!r.has_value());
        BOOST_TEST((r.error() == kh::UploadError::stopped));
        BOOST_TEST(store.objects.empty());
    }
    {
        khold_test::MemoryStore store;
        store.fail_next = 2;  // the default 3 attempts get through
        BOOST_TEST(run(job(7, all_chunks()), store, col).has_value());
    }
    {
        khold_test::MemoryStore store;
        store.fail_next = 1000;
        const auto r = run(job(7, all_chunks()), store, col);
        BOOST_REQUIRE(!r.has_value());
        BOOST_TEST((r.error() == kh::UploadError::store_failed));
    }
}

BOOST_AUTO_TEST_CASE(malformed_jobs_are_refused) {
    khold_test::MemoryStore store;
    Column col;
    BOOST_TEST(!run(job(7, {32}), store, col).has_value());    // past the column
    BOOST_TEST(!run(job(7, {3, 2}), store, col).has_value());  // out of order
    BOOST_TEST(!run(job(7, {2, 2}), store, col).has_value());  // twice
    BOOST_TEST(!run(job(0, {2}), store, col).has_value());     // no cut
    auto j = job(7, {2});
    j.group = 2;  // width 2
    BOOST_TEST(!run(j, store, col).has_value());
    BOOST_TEST(store.objects.empty());
}

BOOST_AUTO_TEST_SUITE_END()

// Task 27f: the node's configured stores. An upload goes to the store the
// op names, under that store's prefix; a store the node lacks fails it.
BOOST_AUTO_TEST_CASE(uploads_go_to_the_named_store_under_its_prefix) {
    kythira::khold::node::SnapshotStores stores;
    auto owned = std::make_unique<khold_test::MemoryStore>();
    auto* store = owned.get();
    BOOST_TEST(stores.add(3, {.store = std::move(owned), .prefix = std::string(prefix)}));
    BOOST_TEST(
        !stores.add(3, {.store = std::make_unique<khold_test::MemoryStore>(), .prefix = ""}));
    BOOST_TEST(!stores.add(4, {.store = nullptr, .prefix = ""}));
    BOOST_TEST(stores.size() == 1U);

    Column col;
    col.write_chunk(0, 0x11);
    auto j = job(7, all_chunks());
    j.prefix = "ignored";  // the store's prefix wins
    BOOST_TEST(!stores.upload(9, j, col.reader(), {}, {}).has_value());
    BOOST_TEST(
        (stores.upload(9, j, col.reader(), {}, {}).error() == kh::UploadError::store_failed));
    const auto r = stores.upload(3, j, col.reader(), {}, {});
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(store->objects.contains(kh::part_key(prefix, lineage, volume, 7, 0)));
}

BOOST_AUTO_TEST_CASE(store_files_are_checked_before_use) {
    std::random_device rd;
    const auto dir =
        std::filesystem::temp_directory_path() / ("khold_stores_" + std::to_string(rd()));
    std::filesystem::create_directories(dir);
    const auto file = [&](const char* name, const char* text) {
        const auto p = dir / name;
        std::ofstream{p} << text;
        return p;
    };
    namespace kn = kythira::khold::node;
    BOOST_TEST(!kn::load_snapshot_store(dir / "missing").has_value());
    BOOST_TEST(!kn::load_snapshot_store(file("typo", "endpont = http://s3:9000\n")).has_value());
    const auto anon = kn::load_snapshot_store(
        file("anon", "endpoint = http://s3:9000\nbucket = snaps\nprefix = khold\n"));
    BOOST_REQUIRE(anon.has_value());
    BOOST_TEST(anon->prefix == "khold");
    BOOST_TEST(anon->store != nullptr);
    // A secret readable by others is refused; the same file 0600 is not.
    const auto secret = file("secret",
                             "endpoint = http://s3:9000\nbucket = snaps\n"
                             "access_key = AKIDEXAMPLE\nsecret_key = wJalrXUtnFEMI\n");
    std::filesystem::permissions(secret, std::filesystem::perms::owner_read |
                                             std::filesystem::perms::owner_write |
                                             std::filesystem::perms::group_read);
    const auto open = kn::load_snapshot_store(secret);
    BOOST_REQUIRE(!open.has_value());
    BOOST_TEST(open.error().find("readable by group or others") != std::string::npos);
    std::filesystem::permissions(
        secret, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    BOOST_TEST(kn::load_snapshot_store(secret).has_value());
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}
