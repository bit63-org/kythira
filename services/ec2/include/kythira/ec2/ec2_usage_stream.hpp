// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file
/// The usage stream (ec2-controller-scale task 10, Requirement 7, design
/// "Usage stream"): where usage reports go instead of the server group's
/// Raft log.
///
/// - `usage_record`: one usage report as helm sent it, with the server,
///   boot and report sequence that deduplicate replays, and when the fleet
///   node received it (the metering hour).
/// - `usage_stream`: append (durable when it returns true), partitioned by
///   server; read a partition from an opaque cursor; trim below a cursor.
///   Records of one server stay in order within its partition.
/// - `usage_log`: the module's own append-only segment log, one directory
///   per partition, CRC-framed records, fsync before an append returns, a
///   torn tail cut off on open, whole segments dropped by `trim`.
/// - `kinesis_usage_stream`: the same interface over a Kinesis-compatible
///   client (Kythira's Kinesis module where it is enabled), one shard per
///   partition, the server ID as the partition key.
/// - `usage_totals`: the committed per `(account, hour, meter)` totals,
///   each commit idempotent by `(worker, sequence)`, for the account group
///   to host. Exports read it.
///
/// The metering worker and the fleet decorator that writes here are in
/// `ec2_usage_metering.hpp` (they decode antikythera reports).

#include <kythira/ec2/ec2_codec.hpp>

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// One usage report on the stream.
struct usage_record {
    std::uint64_t _server_id = 0;
    std::uint64_t _boot_id = 0;
    std::uint64_t _report_seq = 0;
    std::int64_t _received_ms = 0;
    std::vector<std::byte> _report{};  ///< the report as helm sent it

    friend auto operator==(const usage_record&, const usage_record&) -> bool = default;
};

[[nodiscard]] inline auto encode_usage_record(const usage_record& r) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(1).u64(r._server_id).u64(r._boot_id).u64(r._report_seq).i64(r._received_ms);
    w.bytes(r._report);
    return w.take();
}

[[nodiscard]] inline auto decode_usage_record(std::span<const std::byte> in)
    -> std::optional<usage_record> {
    try {
        codec::reader r{in};
        if (r.u8() != 1) {
            return std::nullopt;
        }
        usage_record out;
        out._server_id = r.u64();
        out._boot_id = r.u64();
        out._report_seq = r.u64();
        out._received_ms = r.i64();
        out._report = r.bytes();
        r.expect_end("usage record");
        return out;
    } catch (const ec2_codec_error&) {
        return std::nullopt;
    }
}

/// A record read back, with the cursor that reads past it.
struct usage_read {
    std::vector<usage_record> _records{};
    std::string _next{};  ///< pass back to `read`; unchanged when nothing was read
};

/// Where usage reports are made durable. Thread-safe.
class usage_stream {
public:
    usage_stream() = default;
    usage_stream(const usage_stream&) = delete;
    auto operator=(const usage_stream&) -> usage_stream& = delete;
    usage_stream(usage_stream&&) = delete;
    auto operator=(usage_stream&&) -> usage_stream& = delete;
    virtual ~usage_stream() = default;

    [[nodiscard]] virtual auto partitions() const -> std::uint32_t = 0;
    [[nodiscard]] virtual auto partition_of(std::uint64_t server) const -> std::uint32_t {
        return static_cast<std::uint32_t>(server % partitions());
    }
    /// Every record is durable when this returns true. False: some may be
    /// (a retry duplicates them, which readers drop by report sequence).
    virtual auto append(std::span<const usage_record> records) -> bool = 0;
    /// Up to `max` records of `partition` after `cursor` ("" = the oldest
    /// kept).
    virtual auto read(std::uint32_t partition, std::string_view cursor, std::size_t max)
        -> usage_read = 0;
    /// Records before `cursor` may go (whole segments or shard retention).
    virtual auto trim(std::uint32_t partition, std::string_view cursor) -> void = 0;
};

namespace usage_detail {

inline auto crc32(std::span<const std::byte> data) -> std::uint32_t {
    static const auto table = [] {
        std::array<std::uint32_t, 256> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1U) != 0 ? 0xEDB88320U ^ (c >> 1U) : c >> 1U;
            }
            t[i] = c;
        }
        return t;
    }();
    std::uint32_t c = 0xFFFFFFFFU;
    for (const auto b : data) {
        c = table[(c ^ static_cast<std::uint32_t>(b)) & 0xFFU] ^ (c >> 8U);
    }
    return c ^ 0xFFFFFFFFU;
}

inline auto put32(std::vector<std::byte>& out, std::uint32_t v) -> void {
    for (int i = 3; i >= 0; --i) {
        out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFFU));
    }
}

inline auto get32(std::span<const std::byte> in) -> std::uint32_t {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        v = (v << 8U) | static_cast<std::uint32_t>(in[static_cast<std::size_t>(i)]);
    }
    return v;
}

inline auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    const auto* end = s.data() + s.size();
    const auto [p, ec] = std::from_chars(s.data(), end, v);
    if (ec != std::errc{} || p != end || s.empty()) {
        return std::nullopt;
    }
    return v;
}

}  // namespace usage_detail

struct usage_log_config {
    std::uint32_t _partitions = 64;
    std::uint64_t _segment_bytes = 64ULL << 20U;  ///< a segment rolls past this
    bool _fsync = true;                           ///< off only in tests
};

/// The module's own usage stream: an append-only segment log.
///
/// Layout: `<dir>/<partition>/<first offset, 20 digits>.seg`. A record on
/// disk is `u32 length, u32 crc32(payload), payload` (big-endian). A
/// partition's offsets are byte positions across its segments, so a cursor
/// is the decimal offset of the next record and stays valid across trims.
/// Opening scans every segment and cuts the last one at the first record
/// that is short or fails its CRC (a crash mid-append): what an append
/// confirmed was fsynced, so only unconfirmed bytes are lost.
class usage_log final : public usage_stream {
public:
    explicit usage_log(std::filesystem::path dir, usage_log_config cfg = {})
        : _dir{std::move(dir)}, _cfg{cfg} {
        _cfg._partitions = std::max<std::uint32_t>(_cfg._partitions, 1);
        std::filesystem::create_directories(_dir);
        for (std::uint32_t p = 0; p < _cfg._partitions; ++p) {
            _parts.push_back(std::make_unique<partition>());
            open_partition(p, *_parts.back());
        }
    }

    usage_log(const usage_log&) = delete;
    auto operator=(const usage_log&) -> usage_log& = delete;
    usage_log(usage_log&&) = delete;
    auto operator=(usage_log&&) -> usage_log& = delete;
    ~usage_log() override {
        for (auto& p : _parts) {
            if (p->_fd >= 0) {
                ::close(p->_fd);
            }
        }
    }

    [[nodiscard]] auto partitions() const -> std::uint32_t override { return _cfg._partitions; }

    auto append(std::span<const usage_record> records) -> bool override {
        std::map<std::uint32_t, std::vector<std::byte>> by_part;
        for (const auto& r : records) {
            auto payload = encode_usage_record(r);
            auto& out = by_part[partition_of(r._server_id)];
            usage_detail::put32(out, static_cast<std::uint32_t>(payload.size()));
            usage_detail::put32(out, usage_detail::crc32(payload));
            out.insert(out.end(), payload.begin(), payload.end());
        }
        bool ok = true;
        for (auto& [p, bytes] : by_part) {
            ok = write(p, *_parts[p], bytes) && ok;
        }
        return ok;
    }

    auto read(std::uint32_t p, std::string_view cursor, std::size_t max) -> usage_read override {
        usage_read out;
        out._next = std::string{cursor};
        if (p >= _parts.size()) {
            return out;
        }
        auto& part = *_parts[p];
        const std::scoped_lock lock{part._mutex};
        std::uint64_t at = part._segments.empty() ? 0 : part._segments.begin()->first;
        if (!cursor.empty()) {
            const auto c = usage_detail::parse_u64(cursor);
            if (!c) {
                return out;
            }
            at = std::max(at, *c);
        }
        while (out._records.size() < max && at < part._end) {
            auto seg = part._segments.upper_bound(at);
            if (seg == part._segments.begin()) {
                break;
            }
            --seg;
            const auto seg_end =
                std::next(seg) == part._segments.end() ? part._end : std::next(seg)->first;
            if (at >= seg_end) {
                at = seg_end;
                continue;
            }
            const auto bytes = read_range(path_of(p, seg->first), at - seg->first, seg_end - at);
            std::size_t off = 0;
            while (out._records.size() < max && off + 8 <= bytes.size()) {
                const auto view = std::span<const std::byte>{bytes};
                const auto len = usage_detail::get32(view.subspan(off));
                if (off + 8 + len > bytes.size()) {
                    break;
                }
                if (auto r = decode_usage_record(view.subspan(off + 8, len))) {
                    out._records.push_back(std::move(*r));
                }
                off += 8 + len;
            }
            at += off;
            if (off == 0) {
                break;
            }
        }
        out._next = std::to_string(at);
        return out;
    }

    auto trim(std::uint32_t p, std::string_view cursor) -> void override {
        const auto c = usage_detail::parse_u64(cursor);
        if (p >= _parts.size() || !c) {
            return;
        }
        auto& part = *_parts[p];
        const std::scoped_lock lock{part._mutex};
        // A segment goes only when the next one starts at or before the
        // cursor: every record in it was read.
        while (part._segments.size() > 1 && std::next(part._segments.begin())->first <= *c) {
            std::error_code ec;
            std::filesystem::remove(path_of(p, part._segments.begin()->first), ec);
            part._segments.erase(part._segments.begin());
        }
    }

    /// Bytes kept across partitions (a metric, and what tests check trims by).
    [[nodiscard]] auto kept_bytes() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& p : _parts) {
            const std::scoped_lock lock{p->_mutex};
            if (!p->_segments.empty()) {
                n += p->_end - p->_segments.begin()->first;
            }
        }
        return n;
    }

    [[nodiscard]] auto segments(std::uint32_t p) const -> std::size_t {
        const std::scoped_lock lock{_parts.at(p)->_mutex};
        return _parts.at(p)->_segments.size();
    }

private:
    struct partition {
        mutable std::mutex _mutex;
        std::map<std::uint64_t, bool> _segments;  ///< first offset of each segment
        std::uint64_t _end = 0;                   ///< offset of the next record
        int _fd = -1;                             ///< the last segment, open for append
    };

    [[nodiscard]] auto dir_of(std::uint32_t p) const -> std::filesystem::path {
        return _dir / std::to_string(p);
    }

    [[nodiscard]] auto path_of(std::uint32_t p, std::uint64_t first) const
        -> std::filesystem::path {
        auto name = std::to_string(first);
        name.insert(0, 20 - std::min<std::size_t>(name.size(), 20), '0');
        return dir_of(p) / (name + ".seg");
    }

    static auto read_range(const std::filesystem::path& path, std::uint64_t off, std::uint64_t n)
        -> std::vector<std::byte> {
        std::vector<std::byte> out(n);
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return {};
        }
        std::size_t got = 0;
        while (got < n) {
            const auto r = ::pread(fd, out.data() + got, n - got, static_cast<off_t>(off + got));
            if (r <= 0) {
                break;
            }
            got += static_cast<std::size_t>(r);
        }
        ::close(fd);
        out.resize(got);
        return out;
    }

    auto open_partition(std::uint32_t p, partition& part) -> void {
        std::filesystem::create_directories(dir_of(p));
        for (const auto& e : std::filesystem::directory_iterator{dir_of(p)}) {
            const auto name = e.path().filename().string();
            if (e.path().extension() != ".seg") {
                continue;
            }
            if (const auto first = usage_detail::parse_u64(name.substr(0, name.size() - 4))) {
                part._segments.emplace(*first, true);
            }
        }
        if (part._segments.empty()) {
            part._segments.emplace(0, true);
        }
        // Only the last segment can hold a torn record; the earlier ones
        // were complete when the next one was started.
        const auto last = std::prev(part._segments.end())->first;
        const auto path = path_of(p, last);
        std::error_code ec;
        const auto size =
            std::filesystem::exists(path, ec) ? std::filesystem::file_size(path, ec) : 0;
        const auto bytes = read_range(path, 0, size);
        std::size_t good = 0;
        const auto view = std::span<const std::byte>{bytes};
        while (good + 8 <= bytes.size()) {
            const auto len = usage_detail::get32(view.subspan(good));
            const auto crc = usage_detail::get32(view.subspan(good + 4));
            if (good + 8 + len > bytes.size() ||
                usage_detail::crc32(view.subspan(good + 8, len)) != crc) {
                break;
            }
            good += 8 + len;
        }
        part._fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        if (part._fd >= 0 && good != bytes.size()) {
            (void)::ftruncate(part._fd, static_cast<off_t>(good));
        }
        part._end = last + good;
    }

    auto write(std::uint32_t p, partition& part, std::span<const std::byte> bytes) -> bool {
        const std::scoped_lock lock{part._mutex};
        const auto last = std::prev(part._segments.end())->first;
        if (part._end > last && part._end - last + bytes.size() > _cfg._segment_bytes) {
            // Roll: the new segment starts at the current end.
            if (part._fd >= 0) {
                ::close(part._fd);
            }
            part._segments.emplace(part._end, true);
            part._fd = ::open(path_of(p, part._end).c_str(),
                              O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        }
        if (part._fd < 0) {
            return false;
        }
        const auto seg = std::prev(part._segments.end())->first;
        std::size_t done = 0;
        while (done < bytes.size()) {
            const auto r = ::pwrite(part._fd, bytes.data() + done, bytes.size() - done,
                                    static_cast<off_t>(part._end - seg + done));
            if (r < 0 && errno == EINTR) {
                continue;
            }
            if (r <= 0) {
                // Unconfirmed: cut back so the next append starts clean.
                (void)::ftruncate(part._fd, static_cast<off_t>(part._end - seg));
                return false;
            }
            done += static_cast<std::size_t>(r);
        }
        if (_cfg._fsync && ::fdatasync(part._fd) != 0) {
            (void)::ftruncate(part._fd, static_cast<off_t>(part._end - seg));
            return false;
        }
        part._end += bytes.size();
        return true;
    }

    std::filesystem::path _dir;
    usage_log_config _cfg;
    std::vector<std::unique_ptr<partition>> _parts;
};

/// The Kinesis calls the usage stream needs, kept small so the real
/// client (Kythira's Kinesis module, or AWS) and a test fake both fit.
class kinesis_client {
public:
    kinesis_client() = default;
    kinesis_client(const kinesis_client&) = delete;
    auto operator=(const kinesis_client&) -> kinesis_client& = delete;
    kinesis_client(kinesis_client&&) = delete;
    auto operator=(kinesis_client&&) -> kinesis_client& = delete;
    virtual ~kinesis_client() = default;

    struct entry {
        std::string _partition_key;
        std::vector<std::byte> _data;
        std::optional<std::string> _explicit_hash_key{};  ///< pins the shard
    };
    struct got {
        std::string _sequence;
        std::vector<std::byte> _data;
    };

    [[nodiscard]] virtual auto shard_count() const -> std::uint32_t = 0;
    /// PutRecords; true only when every entry was accepted.
    virtual auto put_records(std::span<const entry> entries) -> bool = 0;
    /// GetRecords on shard `shard` after sequence `after` ("" = trim horizon).
    virtual auto get_records(std::uint32_t shard, std::string_view after, std::size_t limit)
        -> std::vector<got> = 0;
};

/// The usage stream over Kinesis: partition p is shard p, pinned with an
/// explicit hash key at the start of the shard's range for an evenly split
/// stream of `shard_count` shards, so the server-to-partition map is the
/// same as `usage_log`'s and a metering worker's partition range is a shard
/// range. Trim is the stream's retention: Kinesis drops by age, and the
/// worker's checkpoint is the cursor.
class kinesis_usage_stream final : public usage_stream {
public:
    explicit kinesis_usage_stream(kinesis_client& client) : _client{&client} {}

    [[nodiscard]] auto partitions() const -> std::uint32_t override {
        return std::max<std::uint32_t>(_client->shard_count(), 1);
    }

    /// The decimal start of shard p's hash range in an evenly split stream
    /// (Kinesis hash keys are 128-bit; shard p starts at p * 2^128 / n).
    [[nodiscard]] static auto hash_key_of(std::uint32_t p, std::uint32_t n) -> std::string {
        // Long division of p * 2^128 by n in base 2^32 words.
        std::array<std::uint64_t, 5> num{static_cast<std::uint64_t>(p), 0, 0, 0, 0};
        std::array<std::uint32_t, 5> q{};
        std::uint64_t rem = 0;
        for (std::size_t i = 0; i < num.size(); ++i) {
            const auto cur = (rem << 32U) | num[i];
            q[i] = static_cast<std::uint32_t>(cur / n);
            rem = cur % n;
        }
        // q is the quotient in base 2^32, most significant first; print it.
        std::string out;
        auto words = std::vector<std::uint32_t>(q.begin(), q.end());
        while (std::any_of(words.begin(), words.end(), [](auto w) { return w != 0; })) {
            std::uint64_t r = 0;
            for (auto& w : words) {
                const auto cur = (r << 32U) | w;
                w = static_cast<std::uint32_t>(cur / 10);
                r = cur % 10;
            }
            out.push_back(static_cast<char>('0' + r));
        }
        if (out.empty()) {
            out = "0";
        }
        std::reverse(out.begin(), out.end());
        return out;
    }

    auto append(std::span<const usage_record> records) -> bool override {
        const auto n = partitions();
        std::vector<kinesis_client::entry> entries;
        entries.reserve(records.size());
        for (const auto& r : records) {
            entries.push_back({._partition_key = std::to_string(r._server_id),
                               ._data = encode_usage_record(r),
                               ._explicit_hash_key = hash_key_of(partition_of(r._server_id), n)});
        }
        // PutRecords takes at most 500 entries.
        for (std::size_t i = 0; i < entries.size(); i += 500) {
            const auto len = std::min<std::size_t>(500, entries.size() - i);
            if (!_client->put_records(std::span{entries}.subspan(i, len))) {
                return false;
            }
        }
        return true;
    }

    auto read(std::uint32_t p, std::string_view cursor, std::size_t max) -> usage_read override {
        usage_read out;
        out._next = std::string{cursor};
        for (auto& g : _client->get_records(p, cursor, max)) {
            out._next = g._sequence;
            if (auto r = decode_usage_record(g._data)) {
                out._records.push_back(std::move(*r));
            }
        }
        return out;
    }

    auto trim(std::uint32_t /*partition*/, std::string_view /*cursor*/) -> void override {}

private:
    kinesis_client* _client;
};

// ---------------------------------------------------------------------------
// Committed totals.

/// What a metering worker commits: totals for some (account, hour, meter)
/// keys, added to what is there, once per (worker, sequence).
struct usage_totals_commit {
    std::string _worker;
    std::uint64_t _sequence = 0;  ///< 1, 2, ...: a commit at or below the last applied is a retry
    std::map<std::tuple<std::string, std::int64_t, std::string>, std::uint64_t> _add{};
    std::uint64_t _faults = 0;  ///< readings that went down, billed as zero
};

[[nodiscard]] inline auto encode_usage_totals_commit(const usage_totals_commit& c)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(1).str(c._worker).u64(c._sequence).u64(c._faults);
    w.u32(static_cast<std::uint32_t>(c._add.size()));
    for (const auto& [k, v] : c._add) {
        w.str(std::get<0>(k)).i64(std::get<1>(k)).str(std::get<2>(k)).u64(v);
    }
    return w.take();
}

/// Throws `ec2_codec_error` on bad input, like the other command codecs.
[[nodiscard]] inline auto decode_usage_totals_commit(std::span<const std::byte> in)
    -> usage_totals_commit {
    codec::reader r{in};
    if (r.u8() != 1) {
        throw ec2_codec_error{"usage totals commit: unknown version"};
    }
    usage_totals_commit c;
    c._worker = r.str();
    c._sequence = r.u64();
    c._faults = r.u64();
    for (auto n = r.count(4 + 8 + 4 + 8); n > 0; --n) {
        auto account = r.str();
        const auto hour = r.i64();
        auto meter = r.str();
        c._add[{std::move(account), hour, std::move(meter)}] = r.u64();
    }
    r.expect_end("usage totals commit");
    return c;
}

/// The committed totals: a part the account group hosts (wiring is the
/// fleet layer's, with the exports).
class usage_totals {
public:
    using key = std::tuple<std::string, std::int64_t, std::string>;  ///< account, hour start, meter

    /// True when applied; false for a retry of an applied sequence.
    auto apply(const usage_totals_commit& c) -> bool {
        auto& last = _applied[c._worker];
        if (c._sequence <= last) {
            return false;
        }
        last = c._sequence;
        for (const auto& [k, v] : c._add) {
            _totals[k] += v;
        }
        _faults += c._faults;
        return true;
    }

    /// Hours before `hour_ms` were exported and can go.
    auto drop_before(std::int64_t hour_ms) -> std::size_t {
        std::size_t n = 0;
        for (auto it = _totals.begin(); it != _totals.end();) {
            if (std::get<1>(it->first) < hour_ms) {
                it = _totals.erase(it);
                ++n;
            } else {
                ++it;
            }
        }
        return n;
    }

    [[nodiscard]] auto totals() const -> const std::map<key, std::uint64_t>& { return _totals; }
    [[nodiscard]] auto total(std::string_view account, std::int64_t hour,
                             std::string_view meter) const -> std::uint64_t {
        const auto it = _totals.find(key{std::string{account}, hour, std::string{meter}});
        return it == _totals.end() ? 0 : it->second;
    }
    [[nodiscard]] auto last_applied(std::string_view worker) const -> std::uint64_t {
        const auto it = _applied.find(std::string{worker});
        return it == _applied.end() ? 0 : it->second;
    }
    [[nodiscard]] auto faults() const -> std::uint64_t { return _faults; }

    [[nodiscard]] auto snapshot() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(1).u64(_faults).u32(static_cast<std::uint32_t>(_applied.size()));
        for (const auto& [worker, seq] : _applied) {
            w.str(worker).u64(seq);
        }
        w.u32(static_cast<std::uint32_t>(_totals.size()));
        for (const auto& [k, v] : _totals) {
            w.str(std::get<0>(k)).i64(std::get<1>(k)).str(std::get<2>(k)).u64(v);
        }
        return w.take();
    }

    auto restore(std::span<const std::byte> in) -> void {
        codec::reader r{in};
        if (r.u8() != 1) {
            throw ec2_codec_error{"usage totals snapshot: unknown version"};
        }
        usage_totals next;
        next._faults = r.u64();
        for (auto n = r.count(4 + 8); n > 0; --n) {
            auto worker = r.str();
            next._applied[std::move(worker)] = r.u64();
        }
        for (auto n = r.count(4 + 8 + 4 + 8); n > 0; --n) {
            auto account = r.str();
            const auto hour = r.i64();
            auto meter = r.str();
            next._totals[{std::move(account), hour, std::move(meter)}] = r.u64();
        }
        r.expect_end("usage totals snapshot");
        *this = std::move(next);
    }

private:
    std::map<key, std::uint64_t> _totals;
    std::map<std::string, std::uint64_t, std::less<>> _applied;
    std::uint64_t _faults = 0;
};

}  // namespace kythira::ec2
