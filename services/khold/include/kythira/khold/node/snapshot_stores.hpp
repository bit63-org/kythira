// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The object stores a khold node uploads snapshot columns to
// (.kiro/specs/khold-block-service/ task 27f). A snapshot_upload op names
// a store by ID (SnapshotUpload::store_id); the node is configured with
// one file per store, in the format ak-oar-blk reads its image stores in
// (antikythera src/objstore/image_store_config.hpp: endpoint, bucket,
// prefix, region, style, ca_file, access_key, secret_key), so one file
// can serve both the writers (khold) and the readers (oar-blk restores).
//
// A file holding a secret key must not be readable by group or others,
// as oar-blk requires. The credentials need PUT, HEAD and GET on the
// bucket's lineage prefix; listing and deleting are the controller host's
// (sweeps), not the node's.
//
// Needs kythira_khold_ak_objstore (S3ObjectStore, the config parser).

#include <kythira/khold/node/column_upload.hpp>

#include "objstore/image_store_config.hpp"
#include "objstore/object_store.hpp"
#include "objstore/s3_object_store.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <stop_token>
#include <string>
#include <utility>

#include <sys/stat.h>

namespace kythira::khold::node {

struct SnapshotStore {
    std::unique_ptr<ak::objstore::ObjectStore> store;
    std::string prefix;  // the keys' prefix in the bucket ("" for none)
};

// Reads and checks one store file and opens the store (no request is
// made). The error names the file.
[[nodiscard]] inline auto load_snapshot_store(const std::filesystem::path& path)
    -> std::expected<SnapshotStore, std::string> {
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
    auto store = ak::objstore::S3ObjectStore::create(std::move(cfg->s3));
    if (!store) {
        return std::unexpected(path.string() + ": " + ak::objstore::to_string(store.error()));
    }
    return SnapshotStore{.store = std::move(*store), .prefix = std::move(cfg->prefix)};
}

// The stores a node was configured with, by ID. Safe to use from several
// uploaders at once once loaded (the stores are; the map is not changed).
class SnapshotStores {
public:
    auto add(std::uint32_t id, SnapshotStore s) -> bool {
        return s.store != nullptr && _stores.emplace(id, std::move(s)).second;
    }
    [[nodiscard]] auto find(std::uint32_t id) const -> const SnapshotStore* {
        const auto it = _stores.find(id);
        return it == _stores.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto size() const -> std::size_t { return _stores.size(); }

    // One column upload against store `id`, with the store's prefix: what
    // ServerOptions::upload runs. A store the node does not have fails the
    // upload as store_failed, which the controller retries and, after its
    // attempts, fails the snapshot with.
    [[nodiscard]] auto upload(std::uint32_t id, ColumnUploadJob job, const ReadFrozen& read,
                              const std::function<void(const UploadProgress&)>& progress,
                              const std::stop_token& stop) const
        -> std::expected<UploadResult, UploadError> {
        const auto* s = find(id);
        if (s == nullptr) {
            return std::unexpected(UploadError::store_failed);
        }
        job.prefix = s->prefix;
        return upload_column(job, *s->store, read, progress, stop);
    }

private:
    std::map<std::uint32_t, SnapshotStore> _stores;
};

}  // namespace kythira::khold::node
