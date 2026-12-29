// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_stream_refs.hpp
/// @brief Stream references in server outboxes, the fleet node's resolver
///        and the frame store (`.kiro/specs/ec2-controller-scale/` task 3,
///        Requirements 1.2, 1.4 and 3.1-3.5, design "VPC streams in the
///        network group" and "Frame store").
///
/// A VPC in stream mode costs each member server one small reference in
/// its outbox, not a copy of the VPC's frames:
///
/// - `stream_reference_writer` turns the network group's new stream
///   positions into `store_frame_command`s under the key
///   `n/<vni>/stream/<incarnation>`, version = sequence, so the server
///   group keeps the newest reference per VNI as it keeps frames today,
///   and the existing `drop_frames` of `n/<vni>/` (a server leaving the
///   VPC) drops it too. References for one server group are batched into
///   one append per flush (one proposal per group per window).
/// - `stream_ref_backend` wraps the fleet node's `fleet_backend`: where an
///   outbox record is a reference it sends what the reference stands for,
///   from the member's committed `stream_status` sequence on: the deltas
///   that follow it, or the snapshot and the deltas after it when the
///   deltas do not reach back. A frame up to 16 KiB goes inline (link
///   record 32); a larger one goes to the frame store and the member gets
///   a `FrameNotice` (record 33) when its bulk channel is up, inline
///   otherwise (fleet-scale-networking Requirement 6.3). Record keys name
///   the frame, so a connection carries each frame once.
/// - `frame_store` serves `GET /v1/frames/<sha256>` from an LRU cache by
///   digest (4 GiB by default), filling a miss from the network group
///   through `stream_frame_source`; per-server token buckets on requests
///   and bytes answer 429 with a retry time. Being a cache of committed
///   state it can run inside each fleet node (co-located) or on its own
///   nodes (split), and move between the two with no frame lost: either
///   store can answer any digest the network group still holds.
///
/// `stream_status_commands` turns a member's `StreamStatus` report into
/// the network group's `stream_applied_command`s, which is what a
/// workflow waits on for "live everywhere" (Requirement 1.4,
/// `vpc_stream_group::live_everywhere`).
///
/// `/v1/lookup` (MapEntry lookups) waits for lookup VNIs and the batch
/// form of `MapEntry` (task 7 here, antikythera's batch trailers).
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_vpc_stream_frames.hpp>

#include "proto/frame_notice.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace kythira::ec2 {

using frame_digest = std::array<std::byte, 32>;

[[nodiscard]] inline auto sha256_of(std::span<const std::byte> bytes) -> frame_digest {
    frame_digest out{};
    unsigned int len = 0;
    EVP_Digest(bytes.data(), bytes.size(), reinterpret_cast<unsigned char*>(out.data()), &len,
               EVP_sha256(), nullptr);
    return out;
}

[[nodiscard]] inline auto digest_hex(const frame_digest& d) -> std::string {
    static constexpr std::string_view k_hex = "0123456789abcdef";
    std::string s;
    s.reserve(64);
    for (const auto b : d) {
        const auto v = std::to_integer<unsigned>(b);
        s.push_back(k_hex[v >> 4U]);
        s.push_back(k_hex[v & 0xFU]);
    }
    return s;
}

[[nodiscard]] inline auto parse_digest(std::string_view hex) -> std::optional<frame_digest> {
    if (hex.size() != 64) {
        return std::nullopt;
    }
    frame_digest d{};
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        return -1;
    };
    for (std::size_t i = 0; i < d.size(); ++i) {
        const auto hi = nibble(hex[2 * i]);
        const auto lo = nibble(hex[(2 * i) + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        d.at(i) = static_cast<std::byte>((hi << 4) | lo);
    }
    return d;
}

// ---- references ------------------------------------------------------------------

/// What an outbox holds for a VPC in stream mode: the stream's position.
struct stream_reference {
    std::uint64_t _vpc_id = 0;
    std::uint32_t _vni = 0;
    std::uint32_t _incarnation = 0;
    std::uint64_t _sequence = 0;
    friend auto operator==(const stream_reference&, const stream_reference&) -> bool = default;
};

/// The outbox frame type a reference is stored under (link record 32,
/// `vpc_stream`): never sent as it is, the resolver replaces it.
inline constexpr std::uint16_t k_stream_reference_type =
    static_cast<std::uint16_t>(ak::proto::RecordType::vpc_stream);

[[nodiscard]] inline auto stream_reference_key(std::uint32_t vni, std::uint32_t incarnation)
    -> std::string {
    return "n/" + std::to_string(vni) + "/stream/" + std::to_string(incarnation);
}

[[nodiscard]] inline auto encode_stream_reference(const stream_reference& r)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(1).u64(r._vpc_id).u32(r._vni).u32(r._incarnation).u64(r._sequence);
    return w.take();
}

[[nodiscard]] inline auto decode_stream_reference(std::span<const std::byte> b)
    -> std::optional<stream_reference> {
    try {
        codec::reader r{b};
        if (r.u8() != 1) {
            return std::nullopt;
        }
        stream_reference out;
        out._vpc_id = r.u64();
        out._vni = r.u32();
        out._incarnation = r.u32();
        out._sequence = r.u64();
        r.expect_end("stream reference");
        return out;
    } catch (const ec2_codec_error&) {
        return std::nullopt;
    }
}

/// Collects the newest stream position per (server, VPC) and writes them
/// as one append per server group.
class stream_reference_writer {
public:
    using group_of_fn = std::function<std::uint64_t(std::uint64_t server)>;
    /// Commits one server group's batch; false when it was not committed
    /// (the references stay for the next flush).
    using append_fn =
        std::function<bool(std::uint64_t group, const std::vector<server_command>& batch)>;

    stream_reference_writer(group_of_fn group_of, append_fn append)
        : _group_of{std::move(group_of)}, _append{std::move(append)} {}

    /// The stream's position for every member (newest wins).
    auto note(const vpc_stream& s, std::span<const std::uint64_t> members) -> void {
        if (!s._on || s._sequence == 0) {
            return;
        }
        const stream_reference ref{._vpc_id = s._vpc_id,
                                   ._vni = s._vni,
                                   ._incarnation = s._incarnation,
                                   ._sequence = s._sequence};
        for (const auto m : members) {
            auto& have = _pending[{m, s._vpc_id}];
            if (have._sequence < ref._sequence) {
                have = ref;
            }
        }
    }

    /// One append per server group. Returns how many groups committed.
    auto flush() -> std::size_t {
        std::map<std::uint64_t, std::vector<std::pair<std::uint64_t, stream_reference>>> by_group;
        for (const auto& [k, ref] : _pending) {
            by_group[_group_of(k.first)].emplace_back(k.first, ref);
        }
        std::size_t done = 0;
        for (const auto& [g, refs] : by_group) {
            std::vector<server_command> batch;
            batch.reserve(refs.size());
            for (const auto& [server, ref] : refs) {
                batch.emplace_back(
                    store_frame_command{._server_id = server,
                                        ._key = stream_reference_key(ref._vni, ref._incarnation),
                                        ._type = k_stream_reference_type,
                                        ._version = ref._sequence,
                                        ._key_id = 0,
                                        ._payload = encode_stream_reference(ref)});
            }
            if (_append(g, batch)) {
                ++done;
                for (const auto& [server, ref] : refs) {
                    _pending.erase({server, ref._vpc_id});
                }
            }
        }
        return done;
    }

    [[nodiscard]] auto pending() const -> std::size_t { return _pending.size(); }

private:
    group_of_fn _group_of;
    append_fn _append;
    std::map<std::pair<std::uint64_t, std::uint64_t>, stream_reference> _pending{};
};

// ---- frames from the network group ------------------------------------------------

/// One signed stream frame, named so a connection sends it once.
struct stream_frame {
    std::string _name;  ///< "<vni>/<incarnation>/d/<to>" or ".../s/<id>/<part>"
    std::uint32_t _vni = 0;
    std::uint64_t _sequence = 0;  ///< to_sequence
    std::shared_ptr<const std::vector<std::byte>> _bytes;
    frame_digest _digest{};
};

/// Where the resolver and the frame store get frames: the network group's
/// committed stream state (a leader's or a follower's replica).
class stream_frame_source {
public:
    stream_frame_source() = default;
    stream_frame_source(const stream_frame_source&) = delete;
    auto operator=(const stream_frame_source&) -> stream_frame_source& = delete;
    stream_frame_source(stream_frame_source&&) = delete;
    auto operator=(stream_frame_source&&) -> stream_frame_source& = delete;
    virtual ~stream_frame_source() = default;

    /// What a member at its committed sequence needs to reach the
    /// reference: deltas, or the snapshot then deltas. Empty when it is
    /// up to date or the frames are not signed yet. Membership is the
    /// outbox's: the writer writes references for members, and a server
    /// leaving the VPC has its `n/<vni>/` frames dropped, the reference
    /// with them (no walk of the VPC per server per pass).
    virtual auto frames_for(std::uint64_t server, const stream_reference& ref)
        -> std::vector<stream_frame> = 0;
    /// A frame still held, by digest.
    virtual auto by_digest(const frame_digest& d)
        -> std::shared_ptr<const std::vector<std::byte>> = 0;
};

/// A source over an in-process `vpc_stream_group`, read under the
/// caller's lock (`with`), with a cache of built frames by name.
class group_frame_source final : public stream_frame_source {
public:
    using read_fn = std::function<void(const std::function<void(const vpc_stream_group&)>&)>;

    explicit group_frame_source(read_fn with, std::size_t cache_frames = 4096)
        : _with{std::move(with)}, _cache_frames{cache_frames} {}

    auto frames_for(std::uint64_t server, const stream_reference& ref)
        -> std::vector<stream_frame> override {
        std::vector<stream_frame> out;
        _with([&](const vpc_stream_group& g) {
            const auto* s = g.find_stream(ref._vpc_id);
            const auto* v = g.network().find_vpc(ref._vpc_id);
            if (s == nullptr || v == nullptr || !s->_on || s->_incarnation != ref._incarnation) {
                return;
            }
            auto at = s->_applied.contains(server) ? s->_applied.at(server) : 0;
            const bool deltas_reach = !s->_deltas.empty() && s->_deltas.front()._from <= at + 1;
            if (!deltas_reach) {
                // The member needs the snapshot first; without a signed one
                // newer than it holds, nothing it could apply.
                if (!s->_snapshot || s->_snapshot->_sequence <= at || !s->_snapshot->signed_()) {
                    return;
                }
                for (std::size_t p = 0; p < s->_snapshot->_parts.size(); ++p) {
                    if (auto f = snapshot_part(*s, p)) {
                        out.push_back(std::move(*f));
                    }
                }
                at = s->_snapshot->_sequence;
            }
            for (const auto& d : s->_deltas) {
                if (d._to <= at) {
                    continue;
                }
                if (!d._signature) {
                    break;  // in order: a later delta waits for this one
                }
                if (auto f = delta(*s, d)) {
                    out.push_back(std::move(*f));
                }
            }
        });
        return out;
    }

    auto by_digest(const frame_digest& d)
        -> std::shared_ptr<const std::vector<std::byte>> override {
        {
            std::scoped_lock lock{_mutex};
            if (const auto it = _names.find(digest_hex(d)); it != _names.end()) {
                if (const auto c = _cache.find(it->second); c != _cache.end()) {
                    return c->second._bytes;
                }
            }
        }
        // Not built here (another node built it): look through every
        // retained frame of every stream.
        std::shared_ptr<const std::vector<std::byte>> found;
        _with([&](const vpc_stream_group& g) {
            for (const auto& [id, s] : g.streams()) {
                for (const auto& delta_record : s._deltas) {
                    if (!delta_record._signature) {
                        continue;
                    }
                    if (auto f = delta(s, delta_record); f && f->_digest == d) {
                        found = f->_bytes;
                        return;
                    }
                }
                if (s._snapshot && s._snapshot->signed_()) {
                    for (std::size_t p = 0; p < s._snapshot->_parts.size(); ++p) {
                        if (auto f = snapshot_part(s, p); f && f->_digest == d) {
                            found = f->_bytes;
                            return;
                        }
                    }
                }
            }
        });
        return found;
    }

private:
    read_fn _with;
    std::size_t _cache_frames;
    std::mutex _mutex;
    std::map<std::string, stream_frame> _cache{};
    std::map<std::string, std::string> _names{};  // digest hex -> name
    std::list<std::string> _order{};

    auto remember(stream_frame f) -> stream_frame {
        std::scoped_lock lock{_mutex};
        _names[digest_hex(f._digest)] = f._name;
        _order.push_back(f._name);
        _cache.insert_or_assign(f._name, f);
        while (_cache.size() > _cache_frames && !_order.empty()) {
            const auto it = _cache.find(_order.front());
            if (it != _cache.end()) {
                _names.erase(digest_hex(it->second._digest));
                _cache.erase(it);
            }
            _order.pop_front();
        }
        return f;
    }

    auto cached(const std::string& name) -> std::optional<stream_frame> {
        std::scoped_lock lock{_mutex};
        const auto it = _cache.find(name);
        return it == _cache.end() ? std::nullopt : std::optional{it->second};
    }

    static auto prefix(const vpc_stream& s) -> std::string {
        return std::to_string(s._vni) + "/" + std::to_string(s._incarnation);
    }

    auto delta(const vpc_stream& s, const stream_delta& d) -> std::optional<stream_frame> {
        auto name = prefix(s) + "/d/" + std::to_string(d._to);
        if (auto c = cached(name)) {
            return c;
        }
        auto bytes = build_delta_frame(s, d, d._key_id);
        if (!bytes) {
            return std::nullopt;
        }
        stream_frame f{._name = std::move(name), ._vni = s._vni, ._sequence = d._to};
        f._digest = sha256_of(*bytes);
        f._bytes = std::make_shared<const std::vector<std::byte>>(std::move(*bytes));
        return remember(std::move(f));
    }

    auto snapshot_part(const vpc_stream& s, std::size_t part) -> std::optional<stream_frame> {
        const auto base = prefix(s) + "/s/" + std::to_string(s._snapshot->_id) + "/";
        if (auto c = cached(base + std::to_string(part))) {
            return c;
        }
        auto frames = build_snapshot_frames(s, s._snapshot->_key_id);
        if (!frames) {
            return std::nullopt;
        }
        std::optional<stream_frame> want;
        for (std::size_t p = 0; p < frames->size(); ++p) {
            stream_frame f{._name = base + std::to_string(p),
                           ._vni = s._vni,
                           ._sequence = s._snapshot->_sequence};
            f._digest = sha256_of(frames->at(p));
            f._bytes = std::make_shared<const std::vector<std::byte>>(std::move(frames->at(p)));
            auto kept = remember(std::move(f));
            if (p == part) {
                want = std::move(kept);
            }
        }
        return want;
    }
};

// ---- the frame store --------------------------------------------------------------

struct frame_store_config {
    std::size_t _capacity_bytes = std::size_t{4} << 30U;
    double _requests_per_s = 50;
    double _request_burst = 200;
    double _bytes_per_s = 64.0 * 1024 * 1024;
    double _bytes_burst = 128.0 * 1024 * 1024;
};

struct frame_answer {
    unsigned _status = 200;  ///< 200, 400, 404 or 429
    std::shared_ptr<const std::vector<std::byte>> _body{};
    std::int64_t _retry_after_ms = 0;
};

/// `GET /v1/frames/<sha256>`, by digest, for the servers it serves.
class frame_store {
public:
    explicit frame_store(stream_frame_source& source, frame_store_config cfg = {})
        : _source{&source}, _cfg{cfg} {}

    /// Puts a frame the node built (the resolver does, before a notice).
    auto put(const frame_digest& d, std::shared_ptr<const std::vector<std::byte>> bytes) -> void {
        std::scoped_lock lock{_mutex};
        insert(d, std::move(bytes));
    }

    auto serve(std::uint64_t server, std::string_view method, std::string_view path,
               std::int64_t now_ms) -> frame_answer {
        static constexpr std::string_view k_prefix = "/v1/frames/";
        if (method != "GET" || !path.starts_with(k_prefix)) {
            return {._status = 404};
        }
        const auto d = parse_digest(path.substr(k_prefix.size()));
        if (!d) {
            return {._status = 400};
        }
        std::shared_ptr<const std::vector<std::byte>> bytes;
        {
            std::scoped_lock lock{_mutex};
            auto& b = _buckets[server];
            refill(b, now_ms);
            if (b._requests < 1) {
                ++_refused;
                return {._status = 429,
                        ._retry_after_ms = wait_ms(1 - b._requests, _cfg._requests_per_s)};
            }
            b._requests -= 1;
            bytes = find(*d);
        }
        if (!bytes) {
            bytes = _source->by_digest(*d);  // a miss: read committed state
            if (!bytes || sha256_of(*bytes) != *d) {
                std::scoped_lock lock{_mutex};
                ++_not_found;
                return {._status = 404};
            }
            std::scoped_lock lock{_mutex};
            ++_filled;
            insert(*d, bytes);
        }
        std::scoped_lock lock{_mutex};
        auto& b = _buckets[server];
        const auto size = static_cast<double>(bytes->size());
        if (b._bytes < size && b._bytes < _cfg._bytes_burst) {
            ++_refused;
            b._requests += 1;  // the request did not happen
            return {._status = 429,
                    ._retry_after_ms =
                        wait_ms(std::min(size, _cfg._bytes_burst) - b._bytes, _cfg._bytes_per_s)};
        }
        b._bytes -= size;
        _bytes_served += bytes->size();
        ++_served;
        return {._status = 200, ._body = std::move(bytes)};
    }

    [[nodiscard]] auto bytes_held() const -> std::size_t { return _held; }
    [[nodiscard]] auto served() const -> std::uint64_t { return _served; }
    [[nodiscard]] auto filled() const -> std::uint64_t { return _filled; }
    [[nodiscard]] auto refused() const -> std::uint64_t { return _refused; }
    [[nodiscard]] auto not_found() const -> std::uint64_t { return _not_found; }
    [[nodiscard]] auto bytes_served() const -> std::uint64_t { return _bytes_served; }

private:
    struct bucket {
        double _requests = 0;
        double _bytes = 0;
        std::int64_t _at_ms = 0;
        bool _new = true;
    };
    struct entry {
        std::shared_ptr<const std::vector<std::byte>> _bytes;
        std::list<std::string>::iterator _lru;
    };

    stream_frame_source* _source;
    frame_store_config _cfg;
    std::mutex _mutex;
    std::unordered_map<std::string, entry> _frames{};
    std::list<std::string> _lru{};
    std::map<std::uint64_t, bucket> _buckets{};
    std::size_t _held = 0;
    std::uint64_t _served = 0;
    std::uint64_t _filled = 0;
    std::uint64_t _refused = 0;
    std::uint64_t _not_found = 0;
    std::uint64_t _bytes_served = 0;

    static auto wait_ms(double owed, double rate) -> std::int64_t {
        return rate <= 0
                   ? 1000
                   : std::max<std::int64_t>(1, static_cast<std::int64_t>(owed / rate * 1000.0) + 1);
    }

    auto refill(bucket& b, std::int64_t now_ms) const -> void {
        if (b._new) {
            b = {._requests = _cfg._request_burst,
                 ._bytes = _cfg._bytes_burst,
                 ._at_ms = now_ms,
                 ._new = false};
            return;
        }
        const auto dt = static_cast<double>(std::max<std::int64_t>(0, now_ms - b._at_ms)) / 1000.0;
        b._requests = std::min(_cfg._request_burst, b._requests + (dt * _cfg._requests_per_s));
        b._bytes = std::min(_cfg._bytes_burst, b._bytes + (dt * _cfg._bytes_per_s));
        b._at_ms = now_ms;
    }

    auto find(const frame_digest& d) -> std::shared_ptr<const std::vector<std::byte>> {
        const auto it = _frames.find(digest_hex(d));
        if (it == _frames.end()) {
            return nullptr;
        }
        _lru.splice(_lru.end(), _lru, it->second._lru);
        return it->second._bytes;
    }

    auto insert(const frame_digest& d, std::shared_ptr<const std::vector<std::byte>> bytes)
        -> void {
        auto key = digest_hex(d);
        if (_frames.contains(key)) {
            return;
        }
        _held += bytes->size();
        _lru.push_back(key);
        _frames.emplace(std::move(key), entry{std::move(bytes), std::prev(_lru.end())});
        while (_held > _cfg._capacity_bytes && !_lru.empty()) {
            const auto it = _frames.find(_lru.front());
            _held -= it->second._bytes->size();
            _frames.erase(it);
            _lru.pop_front();
        }
    }
};

// ---- the resolver ------------------------------------------------------------------

struct stream_ref_backend_config {
    std::size_t _inline_limit = ak::proto::max_inline_frame_size;
};

/// A `fleet_backend` that sends what outbox stream references stand for.
class stream_ref_backend final : public fleet_backend {
public:
    /// Whether a server's bulk channel is up (its newest `StreamStatus`).
    using bulk_up_fn = std::function<bool(std::uint64_t server)>;

    stream_ref_backend(fleet_backend& inner, stream_frame_source& source, frame_store* store,
                       bulk_up_fn bulk_up = {}, stream_ref_backend_config cfg = {})
        : _inner{&inner},
          _source{&source},
          _store{store},
          _bulk_up{std::move(bulk_up)},
          _cfg{cfg} {}

    auto link_up(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms)
        -> std::optional<std::uint64_t> override {
        return _inner->link_up(server, boot, now_ms);
    }
    auto link_down(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms) -> void override {
        _inner->link_down(server, boot, now_ms);
    }
    auto submit(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms,
                std::vector<std::vector<std::byte>> reports) -> submit_outcome override {
        return _inner->submit(server, boot, now_ms, std::move(reports));
    }

    auto outbound(std::uint64_t server) -> std::vector<outbound_record> override {
        std::vector<outbound_record> out;
        for (auto& rec : _inner->outbound(server)) {
            if (rec._type != ak::proto::RecordType::vpc_stream) {
                out.push_back(std::move(rec));
                continue;
            }
            const auto ref = decode_stream_reference(rec._payload);
            if (!ref) {
                ++_bad_references;
                continue;
            }
            const bool bulk = _store != nullptr && _bulk_up && _bulk_up(server);
            for (auto& f : _source->frames_for(server, *ref)) {
                if (f._bytes->size() <= _cfg._inline_limit || !bulk) {
                    out.push_back({._key = "stream/" + f._name,
                                   ._type = ak::proto::RecordType::vpc_stream,
                                   ._payload = *f._bytes});
                    ++_inline;
                    continue;
                }
                _store->put(f._digest, f._bytes);
                ak::proto::FrameNoticeRecord n{
                    .server_id = server,
                    .notice = {.kind = ak::proto::FrameKind::vpc_stream,
                               .vni_or_scope = f._vni,
                               .sequence_or_version = f._sequence,
                               .size = static_cast<std::uint32_t>(f._bytes->size()),
                               .sha256 = f._digest}};
                auto payload = ak::proto::encode_frame_notice_record(n);
                if (!payload) {
                    continue;
                }
                out.push_back({._key = "notice/" + f._name,
                               ._type = ak::proto::RecordType::frame_notice,
                               ._payload = {payload->begin(), payload->end()}});
                ++_notices;
            }
        }
        return out;
    }

    [[nodiscard]] auto inline_frames() const -> std::uint64_t { return _inline; }
    [[nodiscard]] auto notices() const -> std::uint64_t { return _notices; }
    [[nodiscard]] auto bad_references() const -> std::uint64_t { return _bad_references; }

private:
    fleet_backend* _inner;
    stream_frame_source* _source;
    frame_store* _store;
    bulk_up_fn _bulk_up;
    stream_ref_backend_config _cfg;
    std::uint64_t _inline = 0;
    std::uint64_t _notices = 0;
    std::uint64_t _bad_references = 0;
};

// ---- stream_status -------------------------------------------------------------------

/// A member's `StreamStatus` as network group commands, for the VNIs it
/// reports that `vpc_of` knows (VNI and incarnation to VPC).
[[nodiscard]] inline auto stream_status_commands(
    std::uint64_t server, const ak::proto::StreamStatus& status,
    const std::function<std::optional<std::uint64_t>(std::uint32_t vni, std::uint32_t incarnation)>&
        vpc_of) -> std::vector<stream_applied_command> {
    std::vector<stream_applied_command> out;
    for (const auto& v : status.vnis) {
        const auto vpc = vpc_of(v.vni, v.incarnation);
        if (!vpc) {
            continue;
        }
        out.push_back({._vpc_id = *vpc,
                       ._server_id = server,
                       ._sequence = v.sequence,
                       ._need_snapshot = (v.flags & ak::proto::stream_vni_need_snapshot) != 0});
    }
    return out;
}

}  // namespace kythira::ec2
