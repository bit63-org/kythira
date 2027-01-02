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
#include <kythira/ec2/ec2_volume_classes.hpp>

#include <raft/block_volume_backend.hpp>

#include "hold/master/master.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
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
    /// Not a backend call: a fleet node's batch of one server's volume
    /// reports for the master (task 12a-3c); answered with the lease
    /// grants waiting for that server.
    reports = 6,
    /// Not a backend call: registers a storage server with the master
    /// (the admin call AddStorageServer, task 12a-3c).
    add_storage_server = 7,
    /// EC2 task 13: an attachment (answered with its generation or a
    /// refusal) and its retirement.
    attach = 8,
    detach = 9,
};
inline constexpr std::uint8_t k_max_volume_call = 9;
/// At most this many reports or grants in one message.
inline constexpr std::size_t k_max_volume_reports = 4096;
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

[[nodiscard]] inline auto encode_volume_attach(const block_attach_spec& a)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(volume_call::attach));
    w.u64(a._volume).u64(a._attachment).u64(a._server).boolean(a._read_only);
    return w.take();
}

[[nodiscard]] inline auto encode_volume_detach(std::uint64_t volume, std::uint64_t attachment)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(volume_call::detach));
    w.u64(volume).u64(attachment);
    return w.take();
}

/// One server's lease grant as the master decided it.
struct volume_lease_grant {
    std::uint64_t _server = 0;
    std::uint64_t _volume = 0;
    std::uint64_t _epoch = 0;
    friend auto operator==(const volume_lease_grant&, const volume_lease_grant&) -> bool = default;
};

/// Runs one server's reports on the leader's master and answers the
/// grants waiting for it.
using volume_reports_fn = std::function<std::vector<volume_lease_grant>(
    std::uint64_t server, const std::vector<std::vector<std::byte>>& reports)>;

[[nodiscard]] inline auto encode_volume_reports(std::uint64_t server,
                                                const std::vector<std::vector<std::byte>>& reports)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(volume_call::reports)).u64(server);
    w.u32(static_cast<std::uint32_t>(reports.size()));
    for (const auto& r : reports) {
        w.bytes(r);
    }
    return w.take();
}

[[nodiscard]] inline auto encode_lease_grants(const std::vector<volume_lease_grant>& grants)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u32(static_cast<std::uint32_t>(grants.size()));
    for (const auto& g : grants) {
        w.u64(g._server).u64(g._volume).u64(g._epoch);
    }
    return w.take();
}

/// The grants an answer to `reports` carries; nothing for no answer or
/// one that does not decode (the primary asks again within its lease).
[[nodiscard]] inline auto decode_lease_grants(const std::optional<std::vector<std::byte>>& answer)
    -> std::optional<std::vector<volume_lease_grant>> {
    if (!answer) {
        return std::nullopt;
    }
    try {
        codec::reader r(*answer);
        if (r.u8() != k_volume_call_version) {
            return std::nullopt;
        }
        const auto n = r.count(24);
        if (n > k_max_volume_reports) {
            return std::nullopt;
        }
        std::vector<volume_lease_grant> out(n);
        for (auto& g : out) {
            g._server = r.u64();
            g._volume = r.u64();
            g._epoch = r.u64();
        }
        r.expect_end("lease grants");
        return out;
    } catch (const ec2_codec_error&) {
        return std::nullopt;
    }
}

/// The leader's side of a `reports` message: nothing when `call` is not
/// one or does not decode.
[[nodiscard]] inline auto serve_volume_reports(const volume_reports_fn& on_reports,
                                               std::span<const std::byte> call)
    -> std::optional<std::vector<std::byte>> {
    try {
        codec::reader r(call);
        if (r.u8() != k_volume_call_version ||
            r.enumeration<volume_call>(k_max_volume_call) != volume_call::reports) {
            return std::nullopt;
        }
        const auto server = r.u64();
        const auto n = r.count(4);
        if (server == 0 || n > k_max_volume_reports) {
            return std::nullopt;
        }
        std::vector<std::vector<std::byte>> reports(n);
        for (auto& rep : reports) {
            rep = r.bytes();
        }
        r.expect_end("volume reports");
        return encode_lease_grants(on_reports(server, reports));
    } catch (const ec2_codec_error&) {
        return std::nullopt;
    }
}

/// What registering a storage server came to.
enum class storage_server_outcome : std::uint8_t {
    added = 0,
    unavailable = 1,  ///< no controller answered: retry
    refused = 2,      ///< the backend's controller refused it (`_reason`)
};
struct storage_server_answer {
    storage_server_outcome _outcome = storage_server_outcome::unavailable;
    /// The refusal as the backend names it (hold's `Error`, khold's
    /// `Error` or `InventoryError`): the two controllers' codes differ.
    std::string _reason;
};
inline constexpr std::size_t k_max_storage_server_reason = 64;

/// One server's storage role, for the controller of `backend`: hold's
/// volume master reads every field; khold's controller reads all but
/// `capacity_bytes` (its servers' drives come with their capacity
/// reports).
using storage_server_fn = std::function<storage_server_answer(
    const ak::hold::master::StorageServer& server, volume_backend_kind backend)>;

[[nodiscard]] inline auto encode_add_storage_server(const ak::hold::master::StorageServer& s,
                                                    volume_backend_kind backend)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(volume_call::add_storage_server));
    w.u64(s.server_id).raw(s.endpoint).u16(s.port).u32(s.rack).u32(s.power).u64(s.capacity_bytes);
    w.u8(static_cast<std::uint8_t>(backend));
    return w.take();
}

[[nodiscard]] inline auto encode_storage_server_answer(const storage_server_answer& a)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_volume_call_version).u8(static_cast<std::uint8_t>(a._outcome));
    w.str(a._reason.substr(0, k_max_storage_server_reason));
    return w.take();
}

[[nodiscard]] inline auto decode_storage_server_answer(
    const std::optional<std::vector<std::byte>>& answer) -> storage_server_answer {
    if (!answer) {
        return {};
    }
    try {
        codec::reader r(*answer);
        if (r.u8() != k_volume_call_version) {
            return {};
        }
        storage_server_answer a;
        a._outcome = r.enumeration<storage_server_outcome>(
            static_cast<std::uint8_t>(storage_server_outcome::refused));
        a._reason = r.str();
        r.expect_end("storage server answer");
        if (a._reason.size() > k_max_storage_server_reason) {
            return {};
        }
        return a;
    } catch (const ec2_codec_error&) {
        return {};
    }
}

/// The leader's side of `add_storage_server`: nothing when `call` is not
/// one or does not decode.
[[nodiscard]] inline auto serve_add_storage_server(const storage_server_fn& add,
                                                   std::span<const std::byte> call)
    -> std::optional<std::vector<std::byte>> {
    try {
        codec::reader r(call);
        if (r.u8() != k_volume_call_version ||
            r.enumeration<volume_call>(k_max_volume_call) != volume_call::add_storage_server) {
            return std::nullopt;
        }
        ak::hold::master::StorageServer s;
        s.server_id = r.u64();
        const auto ep = r.take(s.endpoint.size());
        std::ranges::copy(ep, s.endpoint.begin());
        s.port = r.u16();
        s.rack = r.u32();
        s.power = r.u32();
        s.capacity_bytes = r.u64();
        const auto backend = r.enumeration<volume_backend_kind>(
            static_cast<std::uint8_t>(volume_backend_kind::khold));
        r.expect_end("storage server");
        return encode_storage_server_answer(add(s, backend));
    } catch (const ec2_codec_error&) {
        return std::nullopt;
    }
}

/// The non-backend message a call is, if any.
[[nodiscard]] inline auto volume_message_kind(std::span<const std::byte> call)
    -> std::optional<volume_call> {
    if (call.size() < 2 || std::to_integer<std::uint8_t>(call[0]) != k_volume_call_version) {
        return std::nullopt;
    }
    const auto op = std::to_integer<std::uint8_t>(call[1]);
    if (op == static_cast<std::uint8_t>(volume_call::reports) ||
        op == static_cast<std::uint8_t>(volume_call::add_storage_server)) {
        return static_cast<volume_call>(op);
    }
    return std::nullopt;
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
            case volume_call::reports:
            case volume_call::add_storage_server:
                break;  // not backend calls: serve_volume_reports, serve_add_storage_server
            case volume_call::attach: {
                block_attach_spec a;
                a._volume = r.u64();
                a._attachment = r.u64();
                a._server = r.u64();
                a._read_only = r.boolean();
                r.expect_end("volume call");
                // Refusal `none` and the generation, or the refusal.
                const auto g = backend.attach(a);
                codec::writer w;
                w.u8(k_volume_call_version);
                w.u8(static_cast<std::uint8_t>(g ? block_volume_refusal::none : g.error()));
                if (g) {
                    w.u32(*g);
                }
                return w.take();
            }
            case volume_call::detach: {
                const auto volume = r.u64();
                const auto attachment = r.u64();
                r.expect_end("volume call");
                return d::refusal_answer(backend.detach(volume, attachment));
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

/// The generation an attach answer carries, or its refusal
/// (`unavailable` for no answer or one that does not decode).
[[nodiscard]] inline auto decode_volume_attach(const std::optional<std::vector<std::byte>>& answer)
    -> block_attach_result {
    if (!answer) {
        return block_volume_refusal::unavailable;
    }
    try {
        codec::reader r(*answer);
        if (r.u8() != k_volume_call_version) {
            return block_volume_refusal::unavailable;
        }
        const auto f = r.enumeration<block_volume_refusal>(k_max_volume_refusal);
        if (f != block_volume_refusal::none) {
            r.expect_end("attach answer");
            return f;
        }
        const auto g = r.u32();
        r.expect_end("attach answer");
        return g;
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
    auto attach(const block_attach_spec& a) -> block_attach_result override {
        return decode_volume_attach(_send(encode_volume_attach(a)));
    }
    auto detach(std::uint64_t volume, std::uint64_t attachment) -> block_volume_refusal override {
        return decode_volume_refusal(_send(encode_volume_detach(volume, attachment)));
    }
    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<block_volume_condition> override {
        return decode_volume_condition(_send(encode_volume_call(volume_call::condition, id)));
    }

private:
    volume_call_send _send;
};

}  // namespace kythira::ec2
