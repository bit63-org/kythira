// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_forward.hpp
/// @brief The volume backend's calls, carried from any member to the volume
///        group's leader (`.kiro/specs/ec2-compatible-api/` task 12a-3b;
///        design "The volume master runs on the volume group's leader").
///
/// The volume operations run on every member, but the backend behind them
/// (the router, the hold master, khold's controller) runs only on the
/// volume group's leader: placement, epochs and the replicas' reports
/// live in its memory. A member that does not lead sends each
/// `block_volume_backend` call there and answers with what came back.
/// ec2_node carries the bytes over its forwarding path (HMAC under
/// `EC2_FORWARD_SECRET`, as proposals go); this header is only the call's
/// encoding, the leader's side (`serve_volume_call`) and the follower's
/// backend (`forwarded_volume_backend`).
///
/// A call that cannot reach a leader answers `unavailable` (a describe:
/// no condition), which the volume operations turn into a retryable
/// error, never into a state.
///
/// ### Wire format
///
/// A call is a version byte (1), the operation byte (`volume_call`) and
/// either a spec (create, modify) or a volume ID. An answer is the
/// version byte and either a refusal byte or, for `condition`, a presence
/// byte and the condition's fields. Big-endian, as the rest of the
/// module's codec.

#include <kythira/ec2/ec2_codec.hpp>

#include <raft/block_volume_backend.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace kythira::ec2 {

inline constexpr std::uint8_t k_volume_call_version = 1;
inline constexpr std::string_view k_volume_call_path = "/_kythira/ec2/v1/volume";

enum class volume_call : std::uint8_t {
    create = 1,
    destroy = 2,
    modify = 3,
    enable_io = 4,
    condition = 5,
};
inline constexpr std::uint8_t k_max_volume_call = 5;
inline constexpr std::uint8_t k_max_volume_refusal =
    static_cast<std::uint8_t>(block_volume_refusal::other);

namespace volume_forward_detail {

inline auto put_spec(codec::writer& w, const block_volume_spec& s) -> void {
    w.u64(s._id).u64(s._lineage).u64(s._capacity_blocks).boolean(s._provisioned).u32(s._iops);
    w.u32(s._mib_per_s).boolean(s._multi_attach);
}

inline auto get_spec(codec::reader& r) -> block_volume_spec {
    block_volume_spec s;
    s._id = r.u64();
    s._lineage = r.u64();
    s._capacity_blocks = r.u64();
    s._provisioned = r.boolean();
    s._iops = r.u32();
    s._mib_per_s = r.u32();
    s._multi_attach = r.boolean();
    return s;
}

inline auto put_condition(codec::writer& w, const block_volume_condition& c) -> void {
    w.u64(c._members).u64(c._reported).u64(c._in_sync).u64(c._replicas).u64(c._attachments);
    w.u64(c._capacity_blocks).boolean(c._serving).boolean(c._io_suspended).boolean(c._impaired);
    w.boolean(c._loss_possible);
}

inline auto get_condition(codec::reader& r) -> block_volume_condition {
    block_volume_condition c;
    c._members = static_cast<std::size_t>(r.u64());
    c._reported = static_cast<std::size_t>(r.u64());
    c._in_sync = static_cast<std::size_t>(r.u64());
    c._replicas = static_cast<std::size_t>(r.u64());
    c._attachments = static_cast<std::size_t>(r.u64());
    c._capacity_blocks = r.u64();
    c._serving = r.boolean();
    c._io_suspended = r.boolean();
    c._impaired = r.boolean();
    c._loss_possible = r.boolean();
    return c;
}

[[nodiscard]] inline auto refusal_answer(block_volume_refusal f) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(f));
    return w.take();
}

}  // namespace volume_forward_detail

[[nodiscard]] inline auto encode_volume_call(volume_call op, const block_volume_spec& spec)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(op));
    volume_forward_detail::put_spec(w, spec);
    return w.take();
}

[[nodiscard]] inline auto encode_volume_call(volume_call op, std::uint64_t id)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(op)).u64(id);
    return w.take();
}

/// The leader's side: runs one encoded call on `backend` and answers it.
/// A call that does not decode answers `other`, so a mismatched build is
/// refused rather than misread.
[[nodiscard]] inline auto serve_volume_call(block_volume_backend& backend,
                                            std::span<const std::byte> call)
    -> std::vector<std::byte> {
    namespace d = volume_forward_detail;
    try {
        codec::reader r(call);
        if (r.u8() != k_volume_call_version) {
            return d::refusal_answer(block_volume_refusal::other);
        }
        const auto op = r.enumeration<volume_call>(k_max_volume_call);
        switch (op) {
            case volume_call::create:
            case volume_call::modify: {
                const auto spec = d::get_spec(r);
                r.expect_end("volume call");
                return d::refusal_answer(op == volume_call::create ? backend.create(spec)
                                                                   : backend.modify(spec));
            }
            case volume_call::destroy:
            case volume_call::enable_io: {
                const auto id = r.u64();
                r.expect_end("volume call");
                return d::refusal_answer(op == volume_call::destroy ? backend.destroy(id)
                                                                    : backend.enable_io(id));
            }
            case volume_call::condition: {
                const auto id = r.u64();
                r.expect_end("volume call");
                codec::writer w;
                w.u8(k_volume_call_version);
                const auto c = backend.condition(id);
                w.boolean(c.has_value());
                if (c) {
                    d::put_condition(w, *c);
                }
                return w.take();
            }
        }
    } catch (const ec2_codec_error&) {
        // below
    }
    return d::refusal_answer(block_volume_refusal::other);
}

/// The refusal an answer carries; `unavailable` for no answer or one that
/// does not decode.
[[nodiscard]] inline auto decode_volume_refusal(const std::optional<std::vector<std::byte>>& answer)
    -> block_volume_refusal {
    if (!answer) {
        return block_volume_refusal::unavailable;
    }
    try {
        codec::reader r(*answer);
        if (r.u8() != k_volume_call_version) {
            return block_volume_refusal::unavailable;
        }
        const auto f = r.enumeration<block_volume_refusal>(k_max_volume_refusal);
        r.expect_end("volume answer");
        return f;
    } catch (const ec2_codec_error&) {
        return block_volume_refusal::unavailable;
    }
}

/// The condition an answer carries; nothing for no answer, an unknown
/// volume, or an answer that does not decode.
[[nodiscard]] inline auto decode_volume_condition(
    const std::optional<std::vector<std::byte>>& answer) -> std::optional<block_volume_condition> {
    if (!answer) {
        return std::nullopt;
    }
    try {
        codec::reader r(*answer);
        if (r.u8() != k_volume_call_version || !r.boolean()) {
            return std::nullopt;
        }
        auto c = volume_forward_detail::get_condition(r);
        r.expect_end("volume condition");
        return c;
    } catch (const ec2_codec_error&) {
        return std::nullopt;
    }
}

/// Sends one encoded call to the volume group's leader and answers its
/// bytes; nothing when no leader answered.
using volume_call_send =
    std::function<std::optional<std::vector<std::byte>>(const std::vector<std::byte>& call)>;

/// The volume operations' backend on a member that does not lead the
/// volume group.
class forwarded_volume_backend final : public block_volume_backend {
public:
    explicit forwarded_volume_backend(volume_call_send send) : _send(std::move(send)) {}

    auto create(const block_volume_spec& spec) -> block_volume_refusal override {
        return decode_volume_refusal(_send(encode_volume_call(volume_call::create, spec)));
    }
    auto destroy(std::uint64_t id) -> block_volume_refusal override {
        return decode_volume_refusal(_send(encode_volume_call(volume_call::destroy, id)));
    }
    auto modify(const block_volume_spec& spec) -> block_volume_refusal override {
        return decode_volume_refusal(_send(encode_volume_call(volume_call::modify, spec)));
    }
    auto enable_io(std::uint64_t id) -> block_volume_refusal override {
        return decode_volume_refusal(_send(encode_volume_call(volume_call::enable_io, id)));
    }
    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<block_volume_condition> override {
        return decode_volume_condition(_send(encode_volume_call(volume_call::condition, id)));
    }

private:
    volume_call_send _send;
};

}  // namespace kythira::ec2
