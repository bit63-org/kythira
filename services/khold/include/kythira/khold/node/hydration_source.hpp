// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A sourced volume's column content from the object store
// (.kiro/specs/khold-block-service/ task 28c; design "Phase 2: restore,
// hydration and clones", "Fetch"). The leader of a group of a volume made
// from a snapshot or an image under the volume's own key asks for one
// column chunk at a time (RaftLocalGroupOptions::fetch_source); this is
// what answers on a node.
//
// ColumnSource::open streams the source's manifest once (antikythera's
// stream_manifest: HEAD-bounded, ranged pieces, the name checked at the
// end) and keeps only the digests of this group's column, 32 bytes a
// column chunk, so a 16 TiB snapshot costs a group of a width-8 volume
// 64 MiB, not the manifest's 512 MiB. It keeps nothing until the stream
// finished and the manifest's SHA-256 matched its name: the digests it
// was handed are not to be trusted before that.
//
// fetch() reads one chunk object (chunked manifests: lineage-<id>/chunks/
// <digest>, a snapshot's or a version 2 image's) or one range of a
// version 1 image's data object, and checks it against its digest before
// anyone sees it. A digest of zeros is a hole: no fetch, and the answer
// says how many holes follow, so the leader marks a long empty stretch
// with one entry. Errors the store may get over (connection, a bad or
// corrupt response, a timeout) answer `unavailable` once every attempt
// failed; a missing object or refused credentials answer `failed`.
//
// HydrationSources is the node's fetch_source: a small pool of worker
// threads, the ColumnSource of each group opened on first use (one at a
// time per group; others for it wait), and the store looked up by the
// layout's store ID through `Resolve`. Blocking calls stay off the
// node's driving thread.

#include "kythira/khold/local_group.hpp"
#include "kythira/khold/snapshot_geometry.hpp"

#include "objstore/image_manifest.hpp"
#include "objstore/manifest_stream.hpp"
#include "objstore/object_store.hpp"
#include "proto/volume_layout.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::khold::node {

struct ColumnSourceOptions {
    std::chrono::milliseconds request_timeout{std::chrono::seconds{10}};
    int attempts{4};  // per request, the first included
    // The whole manifest stream (512 MiB at most, 1 MiB a piece).
    std::chrono::milliseconds manifest_deadline{std::chrono::minutes{10}};
};

class ColumnSource {
public:
    using Digest = ak::objstore::ImageDigest;

    // `store` must outlive the source.
    [[nodiscard]] static auto open(ak::objstore::ObjectStore& store, std::string prefix,
                                   const ak::proto::VolumeLayout& layout, std::uint64_t group_id,
                                   const ColumnSourceOptions& o = {})
        -> std::expected<std::unique_ptr<ColumnSource>, SourceError> {
        namespace os = ak::objstore;
        if (!layout.source || layout.source->kind == ak::proto::LayoutSourceKind::volume_cut) {
            return std::unexpected(SourceError::failed);
        }
        const auto& src = *layout.source;
        auto geometry = SnapshotGeometry::of(layout);
        const auto g =
            std::ranges::find(layout.groups, group_id, &ak::proto::StripeGroup::group_id);
        if (!geometry || g == layout.groups.end()) {
            return std::unexpected(SourceError::failed);
        }
        const auto group = static_cast<std::uint16_t>(g - layout.groups.begin());
        Digest name{};
        std::ranges::copy(src.manifest_name, name.begin());
        const auto hex = os::image_name_hex(name);
        const auto key = src.kind == ak::proto::LayoutSourceKind::snapshot
                             ? os::snapshot_manifest_key(prefix, layout.lineage_id, hex)
                             : os::image_manifest_key(prefix, hex);
        std::vector<Digest> digests(geometry->column_chunks(group));
        const auto volume_chunks = geometry->volume_chunks();
        bool past_end = false;
        auto header = os::stream_manifest(store, key, name,
                                          os::ObjectStore::Clock::now() + o.manifest_deadline,
                                          [&](std::uint32_t index, const Digest& d) {
                                              if (index >= volume_chunks) {
                                                  // The source is larger than the volume: refused
                                                  // below unless it is only holes there (a
                                                  // rounded-up image).
                                                  past_end = past_end || d != Digest{};
                                                  return;
                                              }
                                              const auto at = geometry->to_column(index);
                                              if (at.group == group) {
                                                  digests[at.chunk] = d;
                                              }
                                          });
        if (!header) {
            const auto* fetch = std::get_if<os::FetchError>(&header.error());
            const bool transient =
                fetch != nullptr && (os::retryable(*fetch) || *fetch == os::FetchError::timed_out);
            return std::unexpected(transient ? SourceError::unavailable : SourceError::failed);
        }
        // The chunk is the geometry's (the controller wrote the source's
        // chunk shift into the layout); a smaller volume than its source
        // would lose content.
        if (header->chunk_shift != geometry->chunk_shift || past_end ||
            (!header->chunked && src.kind == ak::proto::LayoutSourceKind::snapshot)) {
            return std::unexpected(SourceError::failed);
        }
        auto out = std::unique_ptr<ColumnSource>(new ColumnSource(store, o));
        out->_geometry = *geometry;
        out->_group = group;
        out->_digests = std::move(digests);
        out->_chunked = header->chunked;
        out->_data_key = header->chunked ? os::lineage_chunks_prefix(prefix, header->lineage_id)
                                         : os::image_data_key(prefix, hex);
        return out;
    }

    // Column chunk `chunk`'s blocks, checked against its digest (blocking).
    [[nodiscard]] auto fetch(std::uint64_t chunk) const -> SourceChunk {
        namespace os = ak::objstore;
        if (chunk >= _digests.size()) {
            return SourceData{};  // past what the source holds: zeros
        }
        if (_digests[chunk] == Digest{}) {
            SourceData hole;
            hole.hole_chunks = 1;
            while (chunk + hole.hole_chunks < _digests.size() &&
                   _digests[chunk + hole.hole_chunks] == Digest{}) {
                ++hole.hole_chunks;
            }
            return hole;
        }
        const auto volume_chunk = _geometry.to_volume(_group, chunk);
        const auto bytes = _geometry.chunk_length_blocks(volume_chunk) * _geometry.block_size;
        std::optional<os::FetchError> last;
        for (int i = 0; i < _o.attempts; ++i) {
            const auto deadline = os::ObjectStore::Clock::now() + _o.request_timeout;
            std::vector<std::byte> data;
            if (_chunked) {
                auto got = _store->get(
                    os::chunk_key(_data_key, os::image_name_hex(_digests[chunk])), bytes, deadline);
                if (!got) {
                    last = got.error();
                } else if (got->size() != bytes) {
                    last = os::FetchError::bad_response;
                } else {
                    data = std::move(*got);
                }
            } else {
                data.resize(bytes);
                auto got = _store->get_range(_data_key, volume_chunk * _geometry.chunk_bytes(),
                                             data, deadline);
                if (!got) {
                    last = got.error();
                    data.clear();
                }
            }
            if (!data.empty()) {
                const auto d = os::sha256_digest(data);
                if (d && *d == _digests[chunk]) {
                    return SourceData{std::move(data), 1};
                }
                last = os::FetchError::corrupt;
            }
            if (*last == os::FetchError::not_found || *last == os::FetchError::denied ||
                *last == os::FetchError::too_large) {
                return std::unexpected(SourceError::failed);
            }
        }
        return std::unexpected(SourceError::unavailable);
    }

    [[nodiscard]] auto column_chunks() const noexcept -> std::uint64_t { return _digests.size(); }

private:
    ColumnSource(ak::objstore::ObjectStore& store, const ColumnSourceOptions& o)
        : _store{&store}, _o{o} {}

    ak::objstore::ObjectStore* _store;
    ColumnSourceOptions _o;
    SnapshotGeometry _geometry{};
    std::uint16_t _group{0};
    std::vector<Digest> _digests;
    bool _chunked{true};
    std::string _data_key;
};

class HydrationSources {
public:
    struct Store {
        ak::objstore::ObjectStore* store{nullptr};
        std::string prefix;
    };
    // The store a layout's store ID names, or nullopt (not configured).
    using Resolve = std::function<std::optional<Store>(std::uint32_t store_id)>;

    explicit HydrationSources(Resolve resolve, std::size_t workers = 4, ColumnSourceOptions o = {})
        : _resolve{std::move(resolve)}, _o{o} {
        for (std::size_t i = 0; i < std::max<std::size_t>(workers, 1); ++i) {
            _workers.emplace_back([this](const std::stop_token& stop) { run(stop); });
        }
    }
    HydrationSources(const HydrationSources&) = delete;
    auto operator=(const HydrationSources&) -> HydrationSources& = delete;
    HydrationSources(HydrationSources&&) = delete;
    auto operator=(HydrationSources&&) -> HydrationSources& = delete;
    // Stops the workers after their current request; queued requests
    // answer `unavailable`.
    ~HydrationSources() {
        std::deque<Job> dropped;
        {
            const std::lock_guard lock{_mu};
            _closed = true;
            dropped.swap(_queue);
        }
        _cv.notify_all();
        for (auto& w : _workers) {
            w.request_stop();
        }
        _cv.notify_all();
        _workers.clear();
        for (auto& j : dropped) {
            j.done(std::unexpected(SourceError::unavailable));
        }
    }

    // RaftLocalGroupOptions::fetch_source.
    [[nodiscard]] auto fetcher() -> SourceFetch {
        return [this](const ak::proto::VolumeLayout& layout, std::uint64_t group_id,
                      std::uint64_t chunk, std::function<void(SourceChunk)> done) {
            {
                const std::lock_guard lock{_mu};
                if (!_closed) {
                    _queue.push_back({layout, group_id, chunk, std::move(done)});
                    _cv.notify_one();
                    return;
                }
            }
            done(std::unexpected(SourceError::unavailable));
        };
    }

    // A group's layout changed source (a retired volume's group ID is
    // never reused, so this is only for tests and shutdown).
    auto forget(std::uint64_t group_id) -> void {
        const std::lock_guard lock{_mu};
        _sources.erase(group_id);
    }

private:
    struct Job {
        ak::proto::VolumeLayout layout;
        std::uint64_t group_id{0};
        std::uint64_t chunk{0};
        std::function<void(SourceChunk)> done;
    };
    struct Entry {
        ak::proto::ManifestName name{};
        std::shared_ptr<ColumnSource> source;  // null while opening
        bool opening{false};
    };

    auto run(const std::stop_token& stop) -> void {
        while (true) {
            Job job;
            {
                std::unique_lock lock{_mu};
                _cv.wait(lock, [&] { return _closed || stop.stop_requested() || !_queue.empty(); });
                if (_closed || stop.stop_requested()) {
                    return;
                }
                job = std::move(_queue.front());
                _queue.pop_front();
            }
            auto src = source_for(job);
            job.done(src ? (*src)->fetch(job.chunk) : SourceChunk{std::unexpected(src.error())});
        }
    }

    // The group's ColumnSource, opening it if nobody has (lock not held).
    auto source_for(const Job& job) -> std::expected<std::shared_ptr<ColumnSource>, SourceError> {
        const auto& name =
            job.layout.source ? job.layout.source->manifest_name : ak::proto::ManifestName{};
        {
            std::unique_lock lock{_mu};
            _cv.wait(lock, [&] {
                const auto it = _sources.find(job.group_id);
                return _closed || it == _sources.end() || !it->second.opening;
            });
            if (_closed) {
                return std::unexpected(SourceError::unavailable);
            }
            auto& e = _sources[job.group_id];
            if (e.source && e.name == name) {
                return e.source;
            }
            e = Entry{name, nullptr, true};
        }
        std::expected<std::shared_ptr<ColumnSource>, SourceError> out =
            std::unexpected(SourceError::failed);
        if (job.layout.source) {
            if (auto store = _resolve ? _resolve(job.layout.source->store_id) : std::nullopt) {
                auto opened =
                    ColumnSource::open(*store->store, store->prefix, job.layout, job.group_id, _o);
                if (opened) {
                    out = std::shared_ptr<ColumnSource>(std::move(*opened));
                } else {
                    out = std::unexpected(opened.error());
                }
            } else {
                out = std::unexpected(SourceError::unavailable);  // not configured (yet)
            }
        }
        {
            const std::lock_guard lock{_mu};
            auto& e = _sources[job.group_id];
            e.opening = false;
            e.source = out ? *out : nullptr;
            if (!out) {
                _sources.erase(job.group_id);
            }
        }
        _cv.notify_all();
        return out;
    }

    Resolve _resolve;
    ColumnSourceOptions _o;
    std::mutex _mu;
    std::condition_variable _cv;
    std::deque<Job> _queue;
    std::map<std::uint64_t, Entry> _sources;
    bool _closed{false};
    std::vector<std::jthread> _workers;  // last: stopped first
};

}  // namespace kythira::khold::node
