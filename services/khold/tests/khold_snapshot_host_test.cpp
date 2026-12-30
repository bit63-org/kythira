// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The controller host's object store work for snapshots
// (.kiro/specs/khold-block-service/ task 27f): a cut's parts interleaved
// into a version 2 manifest, and a lineage swept down to what its kept
// manifests and parts name, against an in-memory store.

#define BOOST_TEST_MODULE khold_snapshot_host_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/snapshot_host.hpp>

#include "khold_memory_object_store.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace kc = kythira::khold::controller;
namespace kh = kythira::khold;
namespace objstore = ak::objstore;

namespace {

constexpr std::uint64_t volume = 0x51;
constexpr std::uint64_t lineage = 0xA11CE;
constexpr std::string_view prefix = "snaps";
const auto far = objstore::ObjectStore::Clock::now() + std::chrono::hours{1};

// 1000 4 KiB blocks over 2 groups, SU 64 KiB, 64 KiB chunks: 63 volume
// chunks, group 0 holding 32 and group 1 31.
auto geometry() -> kh::SnapshotGeometry {
    return kh::SnapshotGeometry::make(1000, 4096, 64U * 1024U, 2, 16).value();
}

auto digest(std::uint8_t b) -> kh::ChunkDigest {
    kh::ChunkDigest d{};
    d.fill(std::byte{b});
    return d;
}

// Group `g`'s part of `cut`, chunk i holding digest(fill + i) (0: a hole).
auto part(std::uint16_t g, std::uint64_t cut, std::uint8_t fill, std::uint64_t vol = volume)
    -> kh::ColumnPart {
    kh::ColumnPart p{geometry(), g, vol, lineage, cut, {}};
    p.chunks.resize(geometry().column_chunks(g));
    for (std::size_t i = 0; i < p.chunks.size(); ++i) {
        p.chunks[i] = fill == 0 ? kh::ChunkDigest{} : digest(static_cast<std::uint8_t>(fill + i));
    }
    return p;
}

auto put_part(khold_test::MemoryStore& s, const kh::ColumnPart& p) -> void {
    s.objects[kh::part_key(prefix, lineage, p.volume_id, p.cut_id, p.group)] =
        kh::encode_part(p).value();
}

auto request(std::uint64_t cut) -> kc::AssembleRequest {
    return {.snapshot_id = 9,
            .volume_id = volume,
            .lineage_id = lineage,
            .cut_id = cut,
            .store_id = 1,
            .geometry = geometry(),
            .parent = {}};
}

auto manifest_key(const objstore::ImageDigest& n) -> std::string {
    return objstore::snapshot_manifest_key(prefix, lineage, objstore::image_name_hex(n));
}

auto chunk_key(const kh::ChunkDigest& d) -> std::string {
    return objstore::chunk_key(objstore::lineage_chunks_prefix(prefix, lineage),
                               objstore::image_name_hex(d));
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_cut_s_parts_become_one_manifest_in_volume_order) {
    khold_test::MemoryStore store;
    put_part(store, part(0, 5, 0x10));
    put_part(store, part(1, 5, 0x80));
    auto r = request(5);
    r.parent = digest(0xEE);
    const auto name = kc::assemble_snapshot_manifest(store, prefix, r, far);
    BOOST_REQUIRE(name.has_value());
    const auto& bytes = store.objects.at(manifest_key(*name));
    const auto m = objstore::decode_named_manifest(bytes, *name);
    BOOST_REQUIRE(m.has_value());
    BOOST_TEST(m->chunked);
    BOOST_TEST(m->encrypted);
    BOOST_TEST(m->lineage_id == lineage);
    BOOST_TEST((m->parent == digest(0xEE)));
    BOOST_TEST((m->key_id == kc::lineage_key_id(lineage)));
    BOOST_TEST(m->logical_block_size == 4096U);
    BOOST_TEST(m->chunk_shift == 16U);
    BOOST_TEST(m->image_bytes == 1000U * 4096U);
    BOOST_REQUIRE(m->chunks.size() == 63U);
    // One chunk per stripe unit, so the groups alternate.
    BOOST_TEST((m->chunks[0] == digest(0x10)));
    BOOST_TEST((m->chunks[1] == digest(0x80)));
    BOOST_TEST((m->chunks[2] == digest(0x11)));
    BOOST_TEST((m->chunks[62] == digest(0x10 + 31)));

    // The same parts give the same manifest.
    const auto again = kc::assemble_snapshot_manifest(store, prefix, r, far);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST((*again == *name));
    // Key IDs tell lineages apart.
    BOOST_TEST((kc::lineage_key_id(1) != kc::lineage_key_id(2)));
}

BOOST_AUTO_TEST_CASE(assembly_refuses_missing_wrong_and_unreachable_parts) {
    khold_test::MemoryStore store;
    put_part(store, part(0, 5, 0x10));
    BOOST_TEST((kc::assemble_snapshot_manifest(store, prefix, request(5), far).error() ==
                kc::AssembleError::missing_part));
    // Group 1's slot holds another cut's part.
    auto stray = part(1, 4, 0x80);
    store.objects[kh::part_key(prefix, lineage, volume, 5, 1)] = kh::encode_part(stray).value();
    BOOST_TEST((kc::assemble_snapshot_manifest(store, prefix, request(5), far).error() ==
                kc::AssembleError::bad_part));
    // Garbage.
    store.objects[kh::part_key(prefix, lineage, volume, 5, 1)] = std::vector<std::byte>(70);
    BOOST_TEST((kc::assemble_snapshot_manifest(store, prefix, request(5), far).error() ==
                kc::AssembleError::bad_part));
    put_part(store, part(1, 5, 0x80));
    store.fail_next = 1;
    BOOST_TEST((kc::assemble_snapshot_manifest(store, prefix, request(5), far).error() ==
                kc::AssembleError::store_failed));
    BOOST_TEST(kc::assemble_snapshot_manifest(store, prefix, request(5), far).has_value());
}

BOOST_AUTO_TEST_CASE(a_sweep_keeps_what_kept_manifests_and_parts_name) {
    khold_test::MemoryStore store;
    store.page_size = 3;  // several pages per listing
    // Cut 3 (below the floor) and cut 5 (the floor) of the volume, a part
    // of a deleted volume, and chunk objects for every digest they name.
    put_part(store, part(0, 3, 0x20));
    put_part(store, part(1, 3, 0x60));
    put_part(store, part(0, 5, 0x10));
    put_part(store, part(1, 5, 0x00));  // all holes
    put_part(store, part(0, 2, 0xA0, 0x99));
    for (int b = 0x10; b < 0xD0; ++b) {
        store.objects[chunk_key(digest(static_cast<std::uint8_t>(b)))] = {std::byte{1}};
    }
    // A kept manifest (cut 3's) and one being deleted (made from cut 5,
    // stored, then asked to go).
    const auto kept = kc::assemble_snapshot_manifest(store, prefix, request(3), far).value();
    store.objects[kh::part_key(prefix, lineage, volume, 6, 0)] =
        kh::encode_part(part(0, 6, 0xC0)).value();
    store.objects[kh::part_key(prefix, lineage, volume, 6, 1)] =
        kh::encode_part(part(1, 6, 0xC0)).value();
    const auto gone = kc::assemble_snapshot_manifest(store, prefix, request(6), far).value();
    store.objects["snaps/lineage-00000000000a11ce/parts/not-a-part"] = {std::byte{2}};

    kc::SweepRequest sweep{.lineage_id = lineage,
                           .store_id = 1,
                           .remove = {gone},
                           .keep = {kept},
                           .floors = {{volume, 5}}};
    BOOST_REQUIRE(kc::sweep_snapshot_lineage(store, prefix, sweep, far));

    BOOST_TEST(!store.objects.contains(manifest_key(gone)));
    BOOST_TEST(store.objects.contains(manifest_key(kept)));
    // Parts: below the floor and the deleted volume's go; the floor's and
    // later stay, as does a key that is no part.
    BOOST_TEST(!store.objects.contains(kh::part_key(prefix, lineage, volume, 3, 0)));
    BOOST_TEST(!store.objects.contains(kh::part_key(prefix, lineage, 0x99, 2, 0)));
    BOOST_TEST(store.objects.contains(kh::part_key(prefix, lineage, volume, 5, 0)));
    BOOST_TEST(store.objects.contains(kh::part_key(prefix, lineage, volume, 6, 1)));
    BOOST_TEST(store.objects.contains("snaps/lineage-00000000000a11ce/parts/not-a-part"));
    // Chunks: cut 3's (the kept manifest), cut 5's and 6's (kept parts).
    BOOST_TEST(store.objects.contains(chunk_key(digest(0x20))));        // cut 3, group 0
    BOOST_TEST(store.objects.contains(chunk_key(digest(0x60))));        // cut 3, group 1
    BOOST_TEST(store.objects.contains(chunk_key(digest(0x10))));        // cut 5
    BOOST_TEST(store.objects.contains(chunk_key(digest(0xC0))));        // cut 6
    BOOST_TEST(!store.objects.contains(chunk_key(digest(0xA0 + 31))));  // only the gone volume's
    BOOST_TEST(!store.objects.contains(chunk_key(digest(0x60 + 31))));  // nothing names it
}

BOOST_AUTO_TEST_CASE(a_sweep_that_cannot_read_a_kept_manifest_deletes_no_chunk) {
    khold_test::MemoryStore store;
    put_part(store, part(0, 3, 0x20));
    put_part(store, part(1, 3, 0x60));
    for (int b = 0x10; b < 0xA0; ++b) {
        store.objects[chunk_key(digest(static_cast<std::uint8_t>(b)))] = {std::byte{1}};
    }
    const auto chunks_before = store.objects.size();
    kc::SweepRequest sweep{.lineage_id = lineage,
                           .store_id = 1,
                           .remove = {},
                           .keep = {digest(0x42)},  // no such manifest
                           .floors = {}};
    BOOST_TEST(!kc::sweep_snapshot_lineage(store, prefix, sweep, far));
    BOOST_TEST(store.objects.size() == chunks_before);
    BOOST_TEST(store.removes.empty());
    // A store that fails mid-listing deletes nothing either.
    sweep.keep.clear();
    store.fail_next = 1;
    BOOST_TEST(!kc::sweep_snapshot_lineage(store, prefix, sweep, far));
    BOOST_TEST(store.removes.empty());
    // Then it runs, and with nothing kept everything goes.
    BOOST_TEST(kc::sweep_snapshot_lineage(store, prefix, sweep, far));
    BOOST_TEST(store.objects.empty());
}
