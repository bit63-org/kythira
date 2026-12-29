// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One stripe group's share of a snapshot upload (.kiro/specs/
// khold-block-service/ task 27e; design "Phase 2: snapshots", "Upload").
//
// upload_column() runs on a worker thread of the group's leader. For each
// pending column chunk of the cut, in order, it reads the chunk's frozen
// view (StripeGroup::read_frozen), hashes it, and stores it as
// lineage-<id>/chunks/<sha256> unless a HEAD finds it there already; a
// chunk none of whose blocks was ever written is a hole and is not stored.
// It then writes the column's part (snapshot_geometry.hpp) at part_key():
// the digest of every column chunk, those the cut did not change taken
// from the group's base part, which it reads back and checks against the
// digest the base's cut_done(ok) recorded before trusting a byte of it.
// The caller proposes cut_done(ok, part digest) with the result.
//
// A chunk the frozen view cannot read whole (a bad or lost block) fails
// the upload with `lost_block`: the snapshot would otherwise name content
// nobody wrote. Repairing such a block from a peer's frozen view first
// comes with the peer cut read clones need (task 28d).
//
// A new leader uploads the column again from the start: every replica keeps
// the same frozen view, and the HEADs make the chunks already stored cheap.
//
// Everything the store returns is untrusted: only the base part is read,
// and it is checked against its digest, then decoded strictly.

#include <kythira/khold/snapshot_geometry.hpp>

#include "objstore/image_manifest.hpp"
#include "objstore/object_store.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <functional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::khold {

// lineage-<id>/parts/<volume>/<cut>/<group> under the store's prefix, the
// IDs as 16 lowercase hex digits and the group index as 4, beside the
// lineage's chunks (ak::objstore::lineage_chunks_prefix).
[[nodiscard]] inline auto part_key(std::string_view prefix, std::uint64_t lineage,
                                   std::uint64_t volume, std::uint64_t cut, std::uint16_t group)
    -> std::string {
    std::array<char, 96> buf{};
    const auto n = std::snprintf(
        buf.data(), buf.size(), "lineage-%016llx/parts/%016llx/%016llx/%04x",
        static_cast<unsigned long long>(lineage), static_cast<unsigned long long>(volume),
        static_cast<unsigned long long>(cut), static_cast<unsigned>(group));
    std::string tail(buf.data(), static_cast<std::size_t>(n));
    if (prefix.empty()) {
        return tail;
    }
    std::string out(prefix);
    out += '/';
    out += tail;
    return out;
}

enum class UploadError : std::uint8_t {
    bad_job,       // a pending chunk outside the column, or no geometry
    base_missing,  // the base part is not in the store
    base_corrupt,  // the base part does not match its digest, or disagrees
    read_failed,   // the frozen view could not be read (store failure)
    lost_block,    // a block of a pending chunk is bad or lost
    store_failed,  // the object store refused or kept failing
    stopped,       // the caller stopped the upload (leadership lost)
    hash_failed,   // SHA-256 failed (the crypto library)
};

[[nodiscard]] constexpr auto to_string(UploadError e) noexcept -> const char* {
    switch (e) {
        case UploadError::bad_job:
            return "bad upload job";
        case UploadError::base_missing:
            return "base part missing";
        case UploadError::base_corrupt:
            return "base part corrupt";
        case UploadError::read_failed:
            return "frozen view unreadable";
        case UploadError::lost_block:
            return "a frozen block is bad or lost";
        case UploadError::store_failed:
            return "object store failed";
        case UploadError::stopped:
            return "stopped";
        case UploadError::hash_failed:
            return "hashing failed";
    }
    return "unknown upload error";
}

struct ColumnUploadJob {
    SnapshotGeometry geometry;
    std::uint16_t group{0};  // index in stripe order
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t cut_id{0};
    // The group's base: the last cut it completed and that part's digest
    // (cut 0: none, so every chunk the cut did not change is a hole).
    std::uint64_t base_cut{0};
    ChunkDigest base_part{};
    std::vector<std::uint64_t> pending;  // column chunks, ascending
    std::string prefix;                  // the store's key prefix
};

struct UploadProgress {
    std::uint64_t chunks_done{0};  // pending chunks handled
    std::uint64_t chunks_total{0};
    std::uint64_t bytes_uploaded{0};  // chunk bytes PUT (not found already)
};

struct UploadResult {
    ChunkDigest part{};  // SHA-256 of the part object
    UploadProgress progress;
};

// Reads column blocks [column_lba, + out / block size) as the cut froze
// them; false when any of them is bad (read() semantics: never served).
// A block never written reads as zeros with CRC 0.
using ReadFrozen = std::function<std::expected<bool, UploadError>(
    std::uint64_t column_lba, std::span<std::byte> out, std::span<std::uint32_t> crcs)>;

struct UploadOptions {
    std::chrono::milliseconds request_timeout{std::chrono::seconds{30}};
    int attempts{3};  // per request, for errors a retry could fix
};

namespace detail::column_upload {

template<typename F>
[[nodiscard]] auto with_retries(const UploadOptions& o, const std::stop_token& stop, F&& f)
    -> decltype(f(ak::objstore::ObjectStore::Clock::time_point{})) {
    auto r = f(ak::objstore::ObjectStore::Clock::now() + o.request_timeout);
    for (int i = 1;
         i < o.attempts && !r && ak::objstore::retryable(r.error()) && !stop.stop_requested();
         ++i) {
        r = f(ak::objstore::ObjectStore::Clock::now() + o.request_timeout);
    }
    return r;
}

[[nodiscard]] inline auto all_zero(std::span<const std::byte> b) -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

[[nodiscard]] inline auto digest_of(std::span<const std::byte> b)
    -> std::expected<ChunkDigest, UploadError> {
    auto d = ak::objstore::sha256_digest(b);
    if (!d) {
        return std::unexpected(UploadError::hash_failed);
    }
    return *d;
}

}  // namespace detail::column_upload

// The base part's digests, checked, or a column of holes without a base.
[[nodiscard]] inline auto base_digests(const ColumnUploadJob& job, ak::objstore::ObjectStore& store,
                                       const UploadOptions& o, const std::stop_token& stop)
    -> std::expected<std::vector<ChunkDigest>, UploadError> {
    const auto count = job.geometry.column_chunks(job.group);
    if (job.base_cut == 0) {
        return std::vector<ChunkDigest>(count);
    }
    const auto key = part_key(job.prefix, job.lineage_id, job.volume_id, job.base_cut, job.group);
    const auto max = part_format::header_size + (count * part_format::digest_size);
    auto bytes = detail::column_upload::with_retries(
        o, stop, [&](auto deadline) { return store.get(key, max, deadline); });
    if (!bytes) {
        return std::unexpected(
            bytes.error() == ak::objstore::FetchError::not_found   ? UploadError::base_missing
            : bytes.error() == ak::objstore::FetchError::too_large ? UploadError::base_corrupt
                                                                   : UploadError::store_failed);
    }
    const auto named = detail::column_upload::digest_of(*bytes);
    if (!named) {
        return std::unexpected(named.error());
    }
    if (*named != job.base_part) {
        return std::unexpected(UploadError::base_corrupt);
    }
    auto part = decode_part(*bytes);
    if (!part || part->geometry != job.geometry || part->group != job.group ||
        part->volume_id != job.volume_id || part->lineage_id != job.lineage_id ||
        part->cut_id != job.base_cut || part->chunks.size() != count) {
        return std::unexpected(UploadError::base_corrupt);
    }
    return std::move(part->chunks);
}

// Uploads the column; see the file comment. `progress` is called after
// every chunk, from this thread.
[[nodiscard]] inline auto upload_column(const ColumnUploadJob& job,
                                        ak::objstore::ObjectStore& store, const ReadFrozen& read,
                                        const std::function<void(const UploadProgress&)>& progress,
                                        const std::stop_token& stop, const UploadOptions& o = {})
    -> std::expected<UploadResult, UploadError> {
    namespace d = detail::column_upload;
    const auto& g = job.geometry;
    const auto count = g.column_chunks(job.group);
    if (job.group >= g.width || job.volume_id == 0 || job.lineage_id == 0 || job.cut_id == 0 ||
        !std::ranges::is_sorted(job.pending) ||
        std::ranges::adjacent_find(job.pending) != job.pending.end() ||
        (!job.pending.empty() && job.pending.back() >= count)) {
        return std::unexpected(UploadError::bad_job);
    }
    auto digests = base_digests(job, store, o, stop);
    if (!digests) {
        return std::unexpected(digests.error());
    }
    const auto chunks_prefix = ak::objstore::lineage_chunks_prefix(job.prefix, job.lineage_id);
    UploadResult result;
    result.progress.chunks_total = job.pending.size();
    std::vector<std::byte> buf;
    std::vector<std::uint32_t> crcs;
    for (const auto c : job.pending) {
        if (stop.stop_requested()) {
            return std::unexpected(UploadError::stopped);
        }
        const auto blocks = g.chunk_length_blocks(g.to_volume(job.group, c));
        buf.assign(blocks * g.block_size, std::byte{0});
        crcs.assign(blocks, 0);
        auto ok = read(c * g.chunk_blocks(), buf, crcs);
        if (!ok) {
            return std::unexpected(ok.error());
        }
        if (!*ok) {
            return std::unexpected(UploadError::lost_block);
        }
        auto& digest = (*digests)[c];
        if (d::all_zero(buf) && std::ranges::all_of(crcs, [](std::uint32_t x) { return x == 0; })) {
            digest = ChunkDigest{};  // never written: a hole
        } else {
            auto hashed = d::digest_of(buf);
            if (!hashed) {
                return std::unexpected(hashed.error());
            }
            digest = *hashed;
            const auto key =
                ak::objstore::chunk_key(chunks_prefix, ak::objstore::image_name_hex(digest));
            auto there =
                d::with_retries(o, stop, [&](auto deadline) { return store.head(key, deadline); });
            if (!there && there.error() != ak::objstore::FetchError::not_found) {
                return std::unexpected(stop.stop_requested() ? UploadError::stopped
                                                             : UploadError::store_failed);
            }
            if (!there || *there != buf.size()) {
                auto put = d::with_retries(
                    o, stop, [&](auto deadline) { return store.put(key, buf, deadline); });
                if (!put) {
                    return std::unexpected(stop.stop_requested() ? UploadError::stopped
                                                                 : UploadError::store_failed);
                }
                result.progress.bytes_uploaded += buf.size();
            }
        }
        ++result.progress.chunks_done;
        if (progress) {
            progress(result.progress);
        }
    }
    ColumnPart part{.geometry = g,
                    .group = job.group,
                    .volume_id = job.volume_id,
                    .lineage_id = job.lineage_id,
                    .cut_id = job.cut_id,
                    .chunks = std::move(*digests)};
    auto bytes = encode_part(part);
    if (!bytes) {
        return std::unexpected(UploadError::bad_job);
    }
    const auto key = part_key(job.prefix, job.lineage_id, job.volume_id, job.cut_id, job.group);
    auto put =
        d::with_retries(o, stop, [&](auto deadline) { return store.put(key, *bytes, deadline); });
    if (!put) {
        return std::unexpected(stop.stop_requested() ? UploadError::stopped
                                                     : UploadError::store_failed);
    }
    auto named = d::digest_of(*bytes);
    if (!named) {
        return std::unexpected(named.error());
    }
    result.part = *named;
    return result;
}

}  // namespace kythira::khold
