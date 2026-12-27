// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_stream_fence.hpp
/// Stream fences: each command of a replication stream applies once in a
/// group, however often it is proposed (redis-migration-tooling, inbound
/// replication).
///
/// Inbound replication (`REPLICAOF`) proposes each command of the primary's
/// stream through the data layer. A proposal whose wait times out, or whose
/// leader steps down, may still commit: Raft keeps the entry in the old
/// leader's log, and a later leader commits it. The worker cannot tell, so
/// it proposes the command again, and a command that is not idempotent
/// (`RPUSH`, `INCR`) then applies twice or more. A partition that cut every
/// link for a few seconds left one `RPUSH` applied nine times.
///
/// The worker therefore wraps each proposal in a fence naming its stream
/// (the job and the primary's replication id) and the command's position in
/// it (the stream offset after the command). Each group's state machine
/// keeps, per stream, the highest position it has applied, and applies a
/// fenced command only when its position is higher; a copy that commits
/// late changes nothing. The worker applies a stream in order, one command
/// at a time, so a position at or below the recorded one is always a copy.
///
/// Record format `0x06`: `u8 0x06`, `u32 BE len, stream`, `u64 BE position`,
/// then the inner record, which is any other record and never a fence. A
/// fence needs format level 6 (`k_redis_fence_level`): a group below it
/// applies the inner record unfenced, though front ends only propose fences
/// to groups that have passed the gate.
///
/// The fences travel with the group's state: in its snapshots (a section
/// after the store, written once the group is at level 6, so a snapshot
/// from before carries none and still loads), whole to every child of a
/// split, and merged, highest position per stream, when groups merge. A
/// group keeps at most `k_redis_stream_fence_capacity` streams, dropping the
/// one it admitted a command from longest ago, which every replica picks
/// the same way.

#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kythira {

/// The most streams one group keeps a position for. Each inbound
/// replication job and replication id is one stream, so this is far more
/// than a cluster runs at once.
inline constexpr std::size_t k_redis_stream_fence_capacity = 256;

/// The longest stream name a fence carries.
inline constexpr std::size_t k_redis_stream_fence_max_name = 1024;

/// Where one command sits in a replication stream.
struct redis_stream_fence {
    std::string _stream;
    std::uint64_t _position = 0;

    auto operator==(const redis_stream_fence&) const -> bool = default;
};

/// A fenced record: its fence and the record it wraps (a view into the
/// buffer the record was decoded from).
struct redis_fenced_record {
    redis_stream_fence _fence;
    std::span<const std::byte> _inner;
};

/// True when `data` is a fenced record (by its version byte alone).
[[nodiscard]] inline auto is_redis_fenced_record(std::span<const std::byte> data) noexcept -> bool {
    return !data.empty() && static_cast<std::uint8_t>(data[0]) == redis_kv_format_version_6;
}

/// Wrap `inner` in `fence`.
///
/// @throws redis_kv_codec_error for an empty or over-long stream name, or
///         an inner record that is empty or itself fenced.
[[nodiscard]] inline auto encode_redis_fenced(const redis_stream_fence& fence,
                                              std::span<const std::byte> inner)
    -> std::vector<std::byte> {
    if (fence._stream.empty() || fence._stream.size() > k_redis_stream_fence_max_name) {
        throw redis_kv_codec_error("a stream fence needs a name of 1 to 1024 bytes");
    }
    if (inner.empty() || is_redis_fenced_record(inner)) {
        throw redis_kv_codec_error("a stream fence wraps one record that is not a fence");
    }
    std::vector<std::byte> out;
    out.reserve(1 + 4 + fence._stream.size() + 8 + inner.size());
    out.push_back(static_cast<std::byte>(redis_kv_format_version_6));
    redis_kv_detail::put_lp_string(out, fence._stream);
    redis_kv_detail::put_u64(out, fence._position);
    redis_kv_detail::put_bytes(out, inner);
    return out;
}

/// Decode a fenced record. The inner record is not decoded.
///
/// @throws redis_kv_codec_error for another version byte, truncation, an
///         empty or over-long name, or an inner record that is empty or
///         fenced.
[[nodiscard]] inline auto decode_redis_fenced(std::span<const std::byte> data)
    -> redis_fenced_record {
    redis_kv_detail::reader in(data);
    if (in.u8() != redis_kv_format_version_6) {
        throw redis_kv_codec_error("not a fenced redis kv record");
    }
    redis_fenced_record out;
    const auto n = in.u32();
    if (n == 0 || n > k_redis_stream_fence_max_name) {
        throw redis_kv_codec_error("a stream fence needs a name of 1 to 1024 bytes");
    }
    out._fence._stream = in.string(n);
    out._fence._position = in.u64();
    out._inner = in.bytes(in.remaining());
    if (out._inner.empty() || is_redis_fenced_record(out._inner)) {
        throw redis_kv_codec_error("a stream fence wraps one record that is not a fence");
    }
    return out;
}

/// The record a log entry carries: the inner record of a fence, otherwise
/// the entry itself. For code that reads an entry's keys or effects.
///
/// @throws redis_kv_codec_error for a malformed fence.
[[nodiscard]] inline auto redis_unfenced(std::span<const std::byte> data)
    -> std::span<const std::byte> {
    return is_redis_fenced_record(data) ? decode_redis_fenced(data)._inner : data;
}

/// The apply result of a fenced copy, which changes nothing: for an `exec`
/// or `script` record, whose result is the command's reply, `+OK`;
/// otherwise the status byte "unchanged". Inbound replication reads only
/// whether a reply is an error.
[[nodiscard]] inline auto redis_fenced_copy_result(std::span<const std::byte> inner)
    -> std::vector<std::byte> {
    if (inner.size() >= 2) {
        const auto op = static_cast<redis_kv_opcode>(inner[1]);
        if (op == redis_kv_opcode::exec || op == redis_kv_opcode::script) {
            return encode_redis_reply(redis_reply::simple("OK"));
        }
    }
    return {std::byte{0}};
}

/// One group's stream positions.
class redis_stream_fences {
public:
    /// Whether a command at `fence` is new to this group: true, and
    /// recorded, when its position is above the stream's recorded one (or
    /// the stream has none); false for a copy.
    auto admit(const redis_stream_fence& fence) -> bool {
        auto it = _streams.find(fence._stream);
        if (it != _streams.end()) {
            if (fence._position <= it->second._position) {
                return false;
            }
            it->second = {fence._position, ++_clock};
            return true;
        }
        if (_streams.size() >= k_redis_stream_fence_capacity) {
            evict_oldest();
        }
        _streams.emplace(fence._stream, entry{fence._position, ++_clock});
        return true;
    }

    /// The recorded position of `stream`, if any.
    [[nodiscard]] auto position(std::string_view stream) const -> std::optional<std::uint64_t> {
        auto it = _streams.find(stream);
        if (it == _streams.end()) {
            return std::nullopt;
        }
        return it->second._position;
    }

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _streams.size(); }
    [[nodiscard]] auto empty() const noexcept -> bool { return _streams.empty(); }

    /// Take on another group's positions (a merge): the higher position of
    /// each stream wins, so no copy either group refused becomes new.
    auto merge(const redis_stream_fences& other) -> void {
        _clock = std::max(_clock, other._clock);
        for (const auto& [name, e] : other._streams) {
            auto [it, inserted] = _streams.try_emplace(name, e);
            if (!inserted) {
                it->second._position = std::max(it->second._position, e._position);
                it->second._touched = std::max(it->second._touched, e._touched);
            }
        }
        while (_streams.size() > k_redis_stream_fence_capacity) {
            evict_oldest();
        }
    }

    auto clear() noexcept -> void {
        _streams.clear();
        _clock = 0;
    }

    /// `u64 BE clock`, `u32 BE count`, then per stream in name order
    /// `u32 BE len, name`, `u64 BE position`, `u64 BE last admitted`.
    auto encode(std::vector<std::byte>& out) const -> void {
        redis_kv_detail::put_u64(out, _clock);
        redis_kv_detail::put_u32(out, static_cast<std::uint32_t>(_streams.size()));
        for (const auto& [name, e] : _streams) {
            redis_kv_detail::put_lp_string(out, name);
            redis_kv_detail::put_u64(out, e._position);
            redis_kv_detail::put_u64(out, e._touched);
        }
    }

    /// The inverse of `encode`, reading from `in`.
    ///
    /// @throws redis_kv_codec_error for truncation, more streams than the
    ///         capacity, a bad name, or names out of order or twice.
    static auto decode(redis_kv_detail::reader& in) -> redis_stream_fences {
        redis_stream_fences out;
        out._clock = in.u64();
        const auto n = in.u32();
        if (n > k_redis_stream_fence_capacity) {
            throw redis_kv_codec_error("too many stream fences");
        }
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto len = in.u32();
            if (len == 0 || len > k_redis_stream_fence_max_name) {
                throw redis_kv_codec_error("a stream fence needs a name of 1 to 1024 bytes");
            }
            auto name = in.string(len);
            entry e;
            e._position = in.u64();
            e._touched = in.u64();
            // In name order, each once, as `encode` writes them: one table
            // has one encoding.
            if (!out._streams.empty() && !(out._streams.rbegin()->first < name)) {
                throw redis_kv_codec_error("stream fences out of order or twice");
            }
            out._streams.emplace_hint(out._streams.end(), std::move(name), e);
        }
        return out;
    }

    auto operator==(const redis_stream_fences&) const -> bool = default;

private:
    struct entry {
        std::uint64_t _position = 0;
        std::uint64_t _touched = 0;
        auto operator==(const entry&) const -> bool = default;
    };

    /// Drop the stream admitted from longest ago (ties by name, so every
    /// replica drops the same one).
    auto evict_oldest() -> void {
        auto oldest = _streams.begin();
        for (auto it = _streams.begin(); it != _streams.end(); ++it) {
            if (it->second._touched < oldest->second._touched) {
                oldest = it;
            }
        }
        if (oldest != _streams.end()) {
            _streams.erase(oldest);
        }
    }

    std::map<std::string, entry, std::less<>> _streams;
    std::uint64_t _clock = 0;
};

}  // namespace kythira
