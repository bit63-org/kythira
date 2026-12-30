// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What the controller's host does with the object store for snapshots
// (.kiro/specs/khold-block-service/ task 27f, design "Manifest" and
// "Deletion and garbage collection"): the two requests the controller
// makes through Transport::assemble_manifest and Transport::sweep_lineage,
// done against an ak::objstore::ObjectStore. khold_testctl calls these;
// so will the EC2 module's volume group leader, the production host.
//
//   assemble_snapshot_manifest  reads the cut's part of every group,
//                               interleaves them in volume order and
//                               stores the version 2 manifest at
//                               snapshot_manifest_key; answers its name.
//                               The same parts always give the same
//                               bytes, so asking again stores the same
//                               object under the same key.
//   sweep_snapshot_lineage      deletes the manifests asked for, keeps
//                               every chunk a kept manifest or a kept part
//                               names, and deletes the rest of the
//                               lineage's chunks and parts. Every object
//                               it keeps is decided before anything is
//                               deleted, and a manifest it cannot read
//                               stops the sweep before any chunk goes.
//
// The manifest's key ID is the lineage's (lineage_key_id): a version 2
// manifest is always encrypted, its chunks being the volume's ciphertext
// under the lineage key, and the ID names that key to a reader.
//
// Both hold what they read in memory (a manifest is 32 bytes per chunk:
// 32 MiB for 1 TiB of 1 MiB chunks) and run synchronously; a host that
// must not block runs them on a worker.

#include <kythira/khold/controller/controller.hpp>
#include <kythira/khold/node/column_upload.hpp>
#include <kythira/khold/snapshot_geometry.hpp>

#include "objstore/image_manifest.hpp"
#include "objstore/object_store.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::khold::controller {

// The key ID a lineage's manifests carry: the lineage ID, little-endian,
// in the first 8 bytes ("khold lineage" in the last 8 tells it apart from
// an image key ID, which oar-blk's packer takes from its operator).
[[nodiscard]] inline auto lineage_key_id(std::uint64_t lineage) -> ak::objstore::ImageKeyId {
    ak::objstore::ImageKeyId id{};
    for (std::size_t i = 0; i < 8; ++i) {
        id[i] = static_cast<std::byte>((lineage >> (8U * i)) & 0xFFU);
    }
    constexpr std::string_view tag = "khold-ln";
    for (std::size_t i = 0; i < tag.size(); ++i) {
        id[8 + i] = static_cast<std::byte>(tag[i]);
    }
    return id;
}

namespace detail::snapshot_host {

[[nodiscard]] inline auto hex(std::string_view s, std::size_t digits)
    -> std::optional<std::uint64_t> {
    if (s.size() != digits || !std::ranges::all_of(s, [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v, 16);
    return v;
}

// A part key's tail "<volume 16>/<cut 16>/<group 4>".
struct PartName {
    std::uint64_t volume{0};
    std::uint64_t cut{0};
};
[[nodiscard]] inline auto parse_part(std::string_view tail) -> std::optional<PartName> {
    if (tail.size() != 16 + 1 + 16 + 1 + 4 || tail[16] != '/' || tail[33] != '/') {
        return std::nullopt;
    }
    const auto v = hex(tail.substr(0, 16), 16);
    const auto c = hex(tail.substr(17, 16), 16);
    if (!v || !c || !hex(tail.substr(34, 4), 4)) {
        return std::nullopt;
    }
    return PartName{*v, *c};
}

// Every key under `prefix`, page by page.
template<typename F>
[[nodiscard]] auto each_key(ak::objstore::ObjectStore& store, const std::string& prefix,
                            ak::objstore::ObjectStore::Clock::time_point deadline, F&& f) -> bool {
    std::string after;
    for (;;) {
        auto page = store.list(prefix, after, deadline);
        if (!page) {
            return false;
        }
        for (const auto& o : page->objects) {
            if (!f(o.key)) {
                return false;
            }
        }
        if (!page->truncated || page->objects.empty()) {
            return true;
        }
        after = page->objects.back().key;
    }
}

[[nodiscard]] inline auto with_slash(std::string s) -> std::string {
    s += '/';
    return s;
}

}  // namespace detail::snapshot_host

[[nodiscard]] inline auto assemble_snapshot_manifest(
    ak::objstore::ObjectStore& store, std::string_view prefix, const AssembleRequest& r,
    ak::objstore::ObjectStore::Clock::time_point deadline)
    -> std::expected<proto::ManifestName, AssembleError> {
    const auto& g = r.geometry;
    std::vector<ColumnPart> parts;
    parts.reserve(g.width);
    for (std::uint16_t i = 0; i < g.width; ++i) {
        const auto bytes = store.get(
            part_key(prefix, r.lineage_id, r.volume_id, r.cut_id, i),
            part_format::header_size + (g.column_chunks(i) * part_format::digest_size), deadline);
        if (!bytes) {
            return std::unexpected(bytes.error() == ak::objstore::FetchError::not_found
                                       ? AssembleError::missing_part
                                   : bytes.error() == ak::objstore::FetchError::too_large
                                       ? AssembleError::bad_part
                                       : AssembleError::store_failed);
        }
        auto p = decode_part(*bytes);
        if (!p || p->geometry != g || p->group != i || p->volume_id != r.volume_id ||
            p->lineage_id != r.lineage_id || p->cut_id != r.cut_id) {
            return std::unexpected(AssembleError::bad_part);
        }
        parts.push_back(std::move(*p));
    }
    auto chunks = assemble_chunks(parts);
    if (!chunks) {
        return std::unexpected(AssembleError::bad_part);
    }
    ak::objstore::ImageManifest m;
    m.encrypted = true;
    m.logical_block_size = g.block_size;
    m.chunk_shift = g.chunk_shift;
    m.image_bytes = g.capacity_blocks * g.block_size;
    m.key_id = lineage_key_id(r.lineage_id);
    m.chunks = std::move(*chunks);
    m.chunked = true;
    m.lineage_id = r.lineage_id;
    m.parent = r.parent;
    const auto bytes = ak::objstore::encode_manifest(m);
    if (!bytes) {
        return std::unexpected(AssembleError::bad_part);
    }
    const auto name = ak::objstore::sha256_digest(*bytes);
    if (!name) {
        return std::unexpected(AssembleError::store_failed);
    }
    const auto key = ak::objstore::snapshot_manifest_key(prefix, r.lineage_id,
                                                         ak::objstore::image_name_hex(*name));
    if (!store.put(key, *bytes, deadline)) {
        return std::unexpected(AssembleError::store_failed);
    }
    return *name;
}

// True once everything the request names is done; false leaves the store
// with nothing deleted that the request keeps (the controller retries).
[[nodiscard]] inline auto sweep_snapshot_lineage(
    ak::objstore::ObjectStore& store, std::string_view prefix, const SweepRequest& r,
    ak::objstore::ObjectStore::Clock::time_point deadline) -> bool {
    namespace d = detail::snapshot_host;
    namespace os = ak::objstore;
    const auto manifest_key = [&](const proto::ManifestName& n) {
        return os::snapshot_manifest_key(prefix, r.lineage_id, os::image_name_hex(n));
    };
    for (const auto& n : r.remove) {
        if (!store.remove(manifest_key(n), deadline)) {
            return false;
        }
    }

    // What stays: the chunks of every kept manifest and every kept part.
    std::set<ChunkDigest> keep;
    const auto max_manifest =
        os::manifest_header_size_chunked + (std::size_t{os::max_snapshot_chunks} * 32U);
    for (const auto& n : r.keep) {
        const auto bytes = store.get(manifest_key(n), max_manifest, deadline);
        if (!bytes) {
            return false;
        }
        const auto m = os::decode_named_manifest(*bytes, n);
        if (!m || m->lineage_id != r.lineage_id) {
            return false;
        }
        for (const auto& c : m->chunks) {
            if (!ColumnPart::is_hole(c)) {
                keep.insert(c);
            }
        }
    }
    const auto kept_part = [&](const d::PartName& p) {
        const auto it =
            std::ranges::find_if(r.floors, [&](const auto& f) { return f.first == p.volume; });
        return it != r.floors.end() && p.cut >= it->second;
    };
    const auto lineage_prefix = d::with_slash(os::lineage_chunks_prefix(prefix, r.lineage_id));
    const auto parts_prefix =
        lineage_prefix.substr(0, lineage_prefix.size() - std::string_view{"chunks/"}.size()) +
        "parts/";
    std::vector<std::string> doomed;
    const bool listed = d::each_key(store, parts_prefix, deadline, [&](const std::string& key) {
        const auto p = d::parse_part(std::string_view{key}.substr(parts_prefix.size()));
        if (!p) {
            return true;  // not a part: not ours to delete
        }
        if (!kept_part(*p)) {
            doomed.push_back(key);
            return true;
        }
        const auto bytes = store.get(key, part_format::max_size, deadline);
        if (!bytes) {
            return false;
        }
        const auto part = decode_part(*bytes);
        if (!part) {
            return false;  // a kept part we cannot read: keep everything
        }
        for (const auto& c : part->chunks) {
            if (!ColumnPart::is_hole(c)) {
                keep.insert(c);
            }
        }
        return true;
    });
    if (!listed) {
        return false;
    }
    const bool chunks_listed =
        d::each_key(store, lineage_prefix, deadline, [&](const std::string& key) {
            const auto name =
                os::parse_image_name(std::string_view{key}.substr(lineage_prefix.size()));
            if (name && !keep.contains(*name)) {
                doomed.push_back(key);
            }
            return true;
        });
    if (!chunks_listed) {
        return false;
    }
    return std::ranges::all_of(
        doomed, [&](const std::string& key) { return store.remove(key, deadline).has_value(); });
}

}  // namespace kythira::khold::controller
