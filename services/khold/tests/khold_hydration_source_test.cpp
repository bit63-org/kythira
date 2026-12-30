// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 28c (.kiro/specs/khold-block-service/ Requirements 17.1 and 17.2,
// design "Phase 2: restore, hydration and clones", "Fetch"): a group's
// column content from a snapshot or an image in an in-memory object
// store.
//
//  1. Each group of a width-2 volume restored from a version 2 snapshot
//     gets exactly its column's chunks, checked against their digests,
//     and runs of holes as one answer.
//  2. A version 1 image (one data object) is read by range.
//  3. A manifest that is missing, does not match its name, has another
//     chunk size or holds content past the volume's end fails to open; a
//     chunk object that is missing fails, one that keeps reading corrupt
//     or failing is unavailable, and one a retry fixes is fetched.
//  4. HydrationSources answers through its workers, opens a group's
//     source once, and says unavailable for a store it does not know.

#define BOOST_TEST_MODULE khold_hydration_source_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/node/hydration_source.hpp>

#include "khold_memory_object_store.hpp"
#include "khold_test_layout.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace kh = kythira::khold;
namespace kn = kythira::khold::node;
namespace os = ak::objstore;
namespace proto = ak::proto;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint32_t su = 1U << 17U;  // 128 KiB: two chunks a unit
constexpr std::uint8_t shift = 16;       // 64 KiB chunks: 16 blocks
constexpr std::uint64_t chunk_blocks = (std::uint64_t{1} << shift) / bs;
constexpr std::size_t width = 2;
constexpr std::uint64_t volume_chunks = 15;                             // the last row is partial
constexpr std::uint64_t capacity = (volume_chunks * chunk_blocks) - 3;  // a short last chunk
constexpr std::uint64_t lineage = 0x1234;
const std::string prefix = "khold";
const std::set<std::uint64_t> holes{4, 5, 6, 7, 13};

auto chunk_bytes(std::uint64_t c) -> std::vector<std::byte> {
    const auto blocks = std::min(chunk_blocks, capacity - (c * chunk_blocks));
    std::vector<std::byte> out(blocks * bs);
    std::mt19937_64 rng{c + 1};
    for (auto& b : out) {
        b = static_cast<std::byte>(rng());
    }
    return out;
}

struct Source {
    khold_test::MemoryStore store;
    os::ImageDigest name{};
    proto::VolumeLayout layout;

    explicit Source(bool chunked = true, std::uint8_t manifest_shift = shift,
                    std::uint64_t image_chunks = volume_chunks) {
        os::ImageManifest m;
        m.encrypted = true;
        m.key_id[0] = std::byte{1};
        m.logical_block_size = bs;
        m.chunk_shift = manifest_shift;
        m.image_bytes = image_chunks == volume_chunks
                            ? capacity * bs
                            : image_chunks * (std::uint64_t{1} << manifest_shift);
        m.chunked = chunked;
        m.lineage_id = chunked ? lineage : 0;
        std::vector<std::byte> data;
        for (std::uint64_t c = 0; c < image_chunks; ++c) {
            if (holes.contains(c)) {
                m.chunks.emplace_back();
                if (!chunked) {
                    data.resize(data.size() + chunk_bytes(c).size());
                }
                continue;
            }
            // Past the volume: content the volume could not hold.
            const auto bytes =
                c < volume_chunks
                    ? chunk_bytes(c)
                    : std::vector<std::byte>(std::size_t{1} << manifest_shift, std::byte{1});
            const auto d = os::sha256_digest(bytes).value();
            m.chunks.push_back(d);
            if (chunked) {
                store.objects[os::chunk_key(os::lineage_chunks_prefix(prefix, lineage),
                                            os::image_name_hex(d))] = bytes;
            } else {
                data.insert(data.end(), bytes.begin(), bytes.end());
            }
        }
        const auto encoded = os::encode_manifest(m).value();
        name = os::sha256_digest(encoded).value();
        const auto hex = os::image_name_hex(name);
        if (chunked) {
            store.objects[os::snapshot_manifest_key(prefix, khold_test::lineage_id, hex)] = encoded;
        } else {
            store.objects[os::image_manifest_key(prefix, hex)] = encoded;
            store.objects[os::image_data_key(prefix, hex)] = data;
        }
        layout = khold_test::layout(1, capacity, bs, su, width);
        proto::LayoutSource src;
        src.kind = chunked ? proto::LayoutSourceKind::snapshot : proto::LayoutSourceKind::image;
        src.chunk_shift = shift;
        src.store_id = 7;
        std::ranges::copy(name, src.manifest_name.begin());
        layout.source = src;
        layout.flags |= proto::layout_flags::sourced;
    }

    [[nodiscard]] auto group_id(std::size_t g) const -> std::uint64_t {
        return layout.groups[g].group_id;
    }
};

auto geometry(const proto::VolumeLayout& l) -> kh::SnapshotGeometry {
    return kh::SnapshotGeometry::of(l).value();
}

}  // namespace

BOOST_AUTO_TEST_CASE(each_group_gets_its_column_from_a_snapshot, *boost::unit_test::timeout(30)) {
    Source s;
    const auto geo = geometry(s.layout);
    std::set<std::uint64_t> seen;
    for (std::size_t g = 0; g < width; ++g) {
        auto src = kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(g));
        BOOST_REQUIRE(src.has_value());
        BOOST_TEST((*src)->column_chunks() == geo.column_chunks(static_cast<std::uint16_t>(g)));
        for (std::uint64_t c = 0; c < (*src)->column_chunks(); ++c) {
            const auto v = geo.to_volume(static_cast<std::uint16_t>(g), c);
            seen.insert(v);
            auto got = (*src)->fetch(c);
            BOOST_REQUIRE(got.has_value());
            if (holes.contains(v)) {
                BOOST_TEST(got->data.empty());
                // Holes that follow in this column come in one answer.
                std::uint64_t run = 1;
                while (c + run < (*src)->column_chunks() &&
                       holes.contains(geo.to_volume(static_cast<std::uint16_t>(g), c + run))) {
                    ++run;
                }
                BOOST_TEST(got->hole_chunks == run);
            } else {
                BOOST_TEST((got->data == chunk_bytes(v)));
            }
        }
        // Past the column: zeros, nothing fetched.
        auto past = (*src)->fetch((*src)->column_chunks());
        BOOST_REQUIRE(past.has_value());
        BOOST_TEST(past->data.empty());
    }
    BOOST_TEST(seen.size() == volume_chunks);  // every chunk, once
}

BOOST_AUTO_TEST_CASE(a_version_1_image_is_read_by_range, *boost::unit_test::timeout(30)) {
    Source s{false};
    const auto geo = geometry(s.layout);
    auto src = kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(1));
    BOOST_REQUIRE(src.has_value());
    for (std::uint64_t c = 0; c < (*src)->column_chunks(); ++c) {
        const auto v = geo.to_volume(1, c);
        auto got = (*src)->fetch(c);
        BOOST_REQUIRE(got.has_value());
        BOOST_TEST((holes.contains(v) ? got->data.empty() : got->data == chunk_bytes(v)));
    }
}

BOOST_AUTO_TEST_CASE(bad_sources_and_chunks_are_refused, *boost::unit_test::timeout(30)) {
    using E = kh::SourceError;
    {
        Source s;  // another name: not found
        s.layout.source->manifest_name[0] ^= std::byte{1};
        BOOST_TEST((kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(0)).error() ==
                    E::failed));
    }
    {
        Source s;  // the manifest's bytes do not match its name
        auto& m = s.store.objects.at(
            os::snapshot_manifest_key(prefix, khold_test::lineage_id, os::image_name_hex(s.name)));
        m.back() ^= std::byte{1};
        BOOST_TEST((kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(0)).error() ==
                    E::failed));
    }
    {
        Source s{true, 17, 8};  // 128 KiB chunks: not the layout's
        BOOST_TEST((kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(0)).error() ==
                    E::failed));
    }
    {
        Source s{true, shift, volume_chunks + 2};  // content past the volume's end
        BOOST_TEST((kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(0)).error() ==
                    E::failed));
    }
    {
        Source s;  // a transient failure opening it
        s.store.fail_next = 100;
        BOOST_TEST((kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(0)).error() ==
                    E::unavailable));
    }
    Source s;
    auto src = kn::ColumnSource::open(s.store, prefix, s.layout, s.group_id(0)).value();
    const auto key = [&](std::uint64_t v) {
        return os::chunk_key(os::lineage_chunks_prefix(prefix, lineage),
                             os::image_name_hex(os::sha256_digest(chunk_bytes(v)).value()));
    };
    // Column chunk 0 is volume chunk 0, column chunk 2 is volume chunk 4
    // (a hole), column chunk 1 volume chunk 1.
    s.store.fail_next = 2;  // a retry fixes it
    BOOST_TEST(src->fetch(0).has_value());
    s.store.objects.at(key(1))[5] ^= std::byte{1};  // corrupt every time
    BOOST_TEST((src->fetch(1).error() == E::unavailable));
    s.store.objects.erase(key(0));
    BOOST_TEST((src->fetch(0).error() == E::failed));
}

BOOST_AUTO_TEST_CASE(sources_answer_through_workers, *boost::unit_test::timeout(30)) {
    Source s;
    int resolved = 0;
    kn::HydrationSources sources{
        [&](std::uint32_t id) -> std::optional<kn::HydrationSources::Store> {
            ++resolved;
            if (id != 7) {
                return std::nullopt;
            }
            return kn::HydrationSources::Store{&s.store, prefix};
        },
        3};
    auto fetch = sources.fetcher();
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::pair<std::uint64_t, kh::SourceChunk>> got;
    const auto geo = geometry(s.layout);
    for (std::uint64_t c = 0; c < geo.column_chunks(1); ++c) {
        fetch(s.layout, s.group_id(1), c, [&, c](kh::SourceChunk r) {
            const std::lock_guard lock{mu};
            got.emplace_back(c, std::move(r));
            cv.notify_all();
        });
    }
    {
        std::unique_lock lock{mu};
        BOOST_REQUIRE(cv.wait_for(lock, std::chrono::seconds{10},
                                  [&] { return got.size() == geo.column_chunks(1); }));
    }
    for (const auto& [c, r] : got) {
        BOOST_REQUIRE(r.has_value());
        const auto v = geo.to_volume(1, c);
        BOOST_TEST((holes.contains(v) ? r->data.empty() : r->data == chunk_bytes(v)));
    }
    BOOST_TEST(resolved == 1);  // opened once for every chunk
    // A store the node has no configuration for.
    auto other = s.layout;
    other.source->store_id = 8;
    std::optional<kh::SourceChunk> answer;
    fetch(other, s.group_id(0), 0, [&](kh::SourceChunk r) {
        const std::lock_guard lock{mu};
        answer = std::move(r);
        cv.notify_all();
    });
    std::unique_lock lock{mu};
    BOOST_REQUIRE(cv.wait_for(lock, std::chrono::seconds{10}, [&] { return answer.has_value(); }));
    BOOST_TEST((answer->error() == kh::SourceError::unavailable));
}
