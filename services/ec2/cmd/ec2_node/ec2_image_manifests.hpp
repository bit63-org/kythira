// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_image_manifests.hpp
/// @brief RegisterImage's `ImageLocation` reader in ec2_node: the image
///        manifest read from the region's image store
///        (`.kiro/specs/ec2-compatible-api/` task 12).
///
/// The region has one image store, configured as `EC2_IMAGE_STORE=ID=PATH`
/// in the format ak-oar-blk and khold_node read their stores in
/// (antikythera `objstore/image_store_config.hpp`), so one file serves the
/// registrar (here), the restorer (khold's leaders, which fetch the image's
/// data by store ID and name) and oar-blk. The ID is the one those readers
/// are configured with; it goes into the image's record and every restore's
/// layout.
///
/// `ImageLocation` is `bucket/key`: the bucket must be the store's, and the
/// key the manifest's own key, `<prefix>/<name>/manifest`, with `<name>` the
/// manifest's SHA-256 in lowercase hex, since that is where a restorer will
/// look for it. The manifest must decode whole and be an image (version 1,
/// unencrypted): a snapshot's chunked manifest belongs to its lineage, and
/// an encrypted image would need a key khold has no way to ask for yet.
///
/// Built where ec2_node composes khold and khold has its object store
/// client (`KYTHIRA_EC2_IMAGE_STORE`, cmd/CMakeLists.txt): only khold
/// restores images.

#include <kythira/ec2/ec2_images.hpp>

#include "objstore/image_manifest.hpp"
#include "objstore/image_store_config.hpp"
#include "objstore/object_store.hpp"
#include "objstore/s3_object_store.hpp"

#include <sys/stat.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::ec2 {

/// The manifests of one object store, the region's image store.
class store_image_manifests final : public image_manifests {
public:
    store_image_manifests(std::unique_ptr<ak::objstore::ObjectStore> store, std::uint32_t id,
                          std::string bucket, std::string prefix,
                          std::chrono::milliseconds timeout = std::chrono::seconds(10))
        : _store(std::move(store)),
          _id(id),
          _bucket(std::move(bucket)),
          _prefix(std::move(prefix)),
          _timeout(timeout) {}

    auto read(std::string_view bucket, std::string_view key) -> found override {
        const auto fail = [](std::string m) {
            return found{._manifest = {}, ._error = std::move(m)};
        };
        if (bucket != _bucket) {
            return fail("ImageLocation names bucket " + std::string(bucket) +
                        "; this region's image store is bucket " + _bucket + ".");
        }
        namespace os = ak::objstore;
        const auto deadline = os::ObjectStore::Clock::now() + _timeout;
        auto bytes = _store->get(key, os::max_manifest_size(false), deadline);
        if (!bytes) {
            return fail("ImageLocation " + std::string(bucket) + "/" + std::string(key) +
                        " could not be read: " + os::to_string(bytes.error()) + ".");
        }
        auto manifest = os::decode_manifest(*bytes);
        if (!manifest) {
            return fail("ImageLocation " + std::string(bucket) + "/" + std::string(key) +
                        " is not an image manifest: " + os::to_string(manifest.error()) + ".");
        }
        const auto header = os::header_of(*manifest);
        if (header.chunked) {
            return fail("ImageLocation names a snapshot's manifest, not an image's.");
        }
        if (header.encrypted) {
            return fail("Encrypted image manifests are not supported.");
        }
        auto name = os::sha256_digest(*bytes);
        if (!name) {
            return fail("The manifest's digest could not be computed.");
        }
        if (key != os::image_manifest_key(_prefix, hex(*name))) {
            return fail("ImageLocation must be the manifest's own key, " +
                        os::image_manifest_key(_prefix, hex(*name)) + ".");
        }
        image_manifest_ref ref;
        ref._location = std::string(bucket) + "/" + std::string(key);
        ref._store = _id;
        static_assert(sizeof(ref._name) == sizeof(*name));
        std::memcpy(ref._name.data(), name->data(), ref._name.size());
        ref._chunk_shift = header.chunk_shift;
        ref._bytes = header.image_bytes;
        return {._manifest = ref, ._error = {}};
    }

    [[nodiscard]] static auto hex(const ak::objstore::ImageDigest& d) -> std::string {
        static constexpr std::string_view digits = "0123456789abcdef";
        std::string out;
        out.reserve(d.size() * 2);
        for (const auto b : d) {
            const auto v = std::to_integer<unsigned>(b);
            out.push_back(digits[v >> 4U]);
            out.push_back(digits[v & 0xFU]);
        }
        return out;
    }

private:
    std::unique_ptr<ak::objstore::ObjectStore> _store;
    std::uint32_t _id;
    std::string _bucket;
    std::string _prefix;
    std::chrono::milliseconds _timeout;
};

/// Opens the store a file describes (no request is made). The error names
/// the file. A file holding a secret key must not be readable by group or
/// others, as oar-blk and khold_node require.
[[nodiscard]] inline auto load_image_manifests(std::uint32_t id, const std::filesystem::path& path)
    -> std::expected<std::unique_ptr<store_image_manifests>, std::string> {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return std::unexpected(path.string() + ": " + std::strerror(errno));
    }
    std::ifstream in{path};
    if (!in) {
        return std::unexpected(path.string() + ": cannot read");
    }
    const std::string text{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    auto cfg = ak::objstore::parse_image_store_config(text);
    if (!cfg) {
        return std::unexpected(path.string() + ": " + cfg.error());
    }
    if (cfg->s3.credentials && (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        return std::unexpected(path.string() +
                               ": holds a secret key but is readable by group or others");
    }
    auto bucket = cfg->s3.bucket;
    auto store = ak::objstore::S3ObjectStore::create(std::move(cfg->s3));
    if (!store) {
        return std::unexpected(path.string() + ": " + ak::objstore::to_string(store.error()));
    }
    return std::make_unique<store_image_manifests>(std::move(*store), id, std::move(bucket),
                                                   std::move(cfg->prefix));
}

}  // namespace kythira::ec2
