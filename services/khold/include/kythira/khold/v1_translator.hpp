// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Hold wire version 1 initiators served by a khold gateway (.kiro/specs/
// khold-block-service/ task 14; design "Gateway and the co-located path";
// Requirement 14.5).
//
// A version 1 initiator sees one primary endpoint per volume and sends
// volume-relative requests. V1Translator stands in for it on the
// gateway: it opens its own version 2 initiator session on the Gateway
// (so admission by attachment, per-attachment QoS and fair queueing are
// the version 2 ones), splits each request at stripe units, sends the
// parts, and answers the version 1 request once every part has answered.
//
//   - HELLO. Role `initiator` only (hold peers have no business here).
//     The version 2 HELLO carries the gateway's current layout epoch, not
//     the initiator's: a version 1 initiator knows its volume's hold-side
//     epoch, which means nothing to khold. Its epoch is echoed back
//     unchanged; fencing comes from the attachment generation, which the
//     version 2 session checks as for any initiator.
//   - Parts that answer `not_leader`, `repairing`, `unknown_group` or
//     `io_suspended` are sent again every `retry` until `deadline` (a
//     version 1 initiator cannot follow a redirect: it has one endpoint).
//     `stale_epoch` reopens the version 2 session at the newer epoch and
//     sends the part again.
//   - The first part status that is not ok and not retried becomes the
//     request's. Version 2 statuses 0 to 12 mean what they mean in
//     version 1; `not_leader`, `repairing` and `unknown_group` that
//     outlast the deadline answer `io_suspended`, and `no_space` answers
//     `io_error`.
//   - FLUSH and PING answer at once: acknowledged writes are durable on
//     the group's in-sync replicas already. Other opcodes are refused.
//
// Threading: the driving thread, like the Gateway.

#include "kythira/khold/gateway.hpp"
#include "kythira/khold/khold_proto.hpp"

#include "proto/hold_wire.hpp"
#include "proto/hold_wire_v2.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace kythira::khold {

struct V1Options {
    std::chrono::milliseconds retry{std::chrono::milliseconds{50}};
    std::chrono::milliseconds deadline{std::chrono::milliseconds{5000}};
};

struct V1Stats {
    std::uint64_t requests{0};
    std::uint64_t parts{0};
    std::uint64_t part_retries{0};
    std::uint64_t reopened{0};  // version 2 sessions reopened at a newer epoch
    std::uint64_t unencodable{0};
};

// Version 2 status as a version 1 initiator understands it.
[[nodiscard]] inline auto to_v1(proto::HoldV2Status s) noexcept -> proto::HoldStatus {
    using S2 = proto::HoldV2Status;
    switch (s) {
        case S2::not_leader:
        case S2::repairing:
        case S2::unknown_group:
            return proto::HoldStatus::io_suspended;
        case S2::no_space:
            return proto::HoldStatus::io_error;
        default:
            return static_cast<proto::HoldStatus>(static_cast<std::uint16_t>(s));
    }
}

class V1Translator {
public:
    using clock = std::chrono::steady_clock;
    using Send = std::function<void(std::vector<std::byte>)>;
    using LayoutOf = std::function<std::optional<proto::VolumeLayout>(std::uint64_t volume)>;

    V1Translator(Gateway& gateway, std::uint64_t peer_server, Send send, LayoutOf layout_of,
                 V1Options options = {})
        : _gw{&gateway},
          _peer{peer_server},
          _send{std::move(send)},
          _layout_of{std::move(layout_of)},
          _o{options} {}

    V1Translator(const V1Translator&) = delete;
    V1Translator(V1Translator&&) = delete;
    auto operator=(const V1Translator&) -> V1Translator& = delete;
    auto operator=(V1Translator&&) -> V1Translator& = delete;
    ~V1Translator() {
        *_alive = false;
        for (const auto id : _sessions) {
            _gw->close_session(id);
        }
    }

    // One version 1 frame. False: the connection must close.
    [[nodiscard]] auto on_frame(std::span<const std::byte> bytes) -> bool {
        auto f = proto::decode_hold_frame(bytes);
        if (!f || proto::is_response(f->header)) {
            return false;
        }
        const auto& h = f->header;
        switch (h.opcode) {
            case proto::HoldOpcode::hello:
                hello(h, std::get<proto::HoldHello>(f->payload));
                return true;
            case proto::HoldOpcode::flush:
            case proto::HoldOpcode::ping: {
                proto::HoldPayload p = std::monostate{};
                if (h.opcode == proto::HoldOpcode::ping) {
                    p = proto::HoldPing{0};
                }
                reply(h, _open ? proto::HoldStatus::ok : proto::HoldStatus::bad_request,
                      std::move(p));
                return true;
            }
            case proto::HoldOpcode::read:
            case proto::HoldOpcode::write:
            case proto::HoldOpcode::write_zeroes:
            case proto::HoldOpcode::discard:
                block(*f);
                return true;
            default:
                reply(h, proto::HoldStatus::bad_request);
                return true;
        }
    }

    // Sends parts whose retry time has come.
    auto tick() -> void {
        const auto now = clock::now();
        while (!_later.empty() && _later.front().first <= now) {
            const auto key = _later.front().second;
            _later.pop_front();
            send_part(key.first, key.second);
        }
    }

    [[nodiscard]] auto stats() const noexcept -> const V1Stats& { return _stats; }
    [[nodiscard]] auto pending() const noexcept -> std::size_t { return _requests.size(); }

private:
    struct Request {
        proto::HoldHeader header;
        std::vector<StripePart> parts;
        std::size_t remaining{0};
        proto::HoldStatus status{proto::HoldStatus::ok};
        std::vector<std::byte> data;  // write payload, or the read being assembled
        std::vector<std::byte> crcs;
        clock::time_point deadline;
    };
    using PartKey = std::pair<std::uint64_t, std::size_t>;  // request serial, part

    auto reply(const proto::HoldHeader& req, proto::HoldStatus status,
               proto::HoldPayload payload = std::monostate{}) -> void {
        proto::HoldFrame f;
        f.header = req;
        f.header.flags = proto::hold_flags::response;
        f.header.status = status;
        if (req.opcode == proto::HoldOpcode::hello) {
            f.header.opcode = proto::HoldOpcode::hello_ok;
        }
        // Version 1: a response that is not ok carries no payload.
        if (status == proto::HoldStatus::ok) {
            f.payload = std::move(payload);
        }
        if (auto bytes = proto::encode_hold_frame(f)) {
            _send(std::move(*bytes));
        } else {
            ++_stats.unencodable;  // a bug here; never the initiator's doing
        }
    }

    // A version 2 session for the current epoch, opened with HELLO; its
    // answers come back through on_v2().
    auto open_v2(std::uint64_t epoch) -> void {
        const auto alive = _alive;
        _v2 = _gw->open_session(_peer, [this, alive](std::vector<std::byte> b) {
            if (*alive) {
                on_v2(b);
            }
        });
        _sessions.push_back(_v2);
        _epoch2 = epoch;
        proto::HoldV2Frame f;
        f.header.opcode = proto::HoldV2Opcode::hello;
        f.header.request_id = 0;
        f.header.volume_id = _volume;
        f.header.epoch = epoch;
        f.header.attachment_id = _attachment;
        f.header.generation = _generation;
        f.payload = proto::HoldV2Hello{proto::HoldV2Role::initiator};
        _hello_pending = true;
        (void)_gw->on_frame(_v2, *proto::encode_hold_v2_frame(f));
    }

    auto hello(const proto::HoldHeader& h, const proto::HoldHello& hello) -> void {
        if (_open || _hello_req || hello.role != proto::HoldPeerRole::initiator) {
            reply(h, proto::HoldStatus::bad_request, proto::HoldHelloOk{});
            return;
        }
        const auto l = _layout_of(h.volume_id);
        if (!l) {
            reply(h, proto::HoldStatus::unknown_volume, proto::HoldHelloOk{});
            return;
        }
        _volume = h.volume_id;
        _attachment = h.attachment_id;
        _generation = h.generation;
        _hello_req = h;
        _layout = *l;
        open_v2(l->epoch);
    }

    auto on_v2(std::span<const std::byte> bytes) -> void {
        const auto f = proto::decode_hold_v2_frame(bytes);
        if (!f) {
            return;
        }
        const auto& h = f->header;
        if (h.opcode == proto::HoldV2Opcode::hello_ok) {
            on_hello(*f);
            return;
        }
        const auto it = _parts.find(h.request_id);
        if (it == _parts.end()) {
            return;
        }
        const auto key = it->second;
        _parts.erase(it);
        on_part(key, *f);
    }

    auto on_hello(const proto::HoldV2Frame& f) -> void {
        _hello_pending = false;
        const auto& h = f.header;
        if (h.status == proto::HoldV2Status::stale_epoch && h.epoch > _epoch2) {
            if (const auto l = _layout_of(_volume)) {
                _layout = *l;
            }
            ++_stats.reopened;
            open_v2(h.epoch);  // the gateway's groups learned a newer layout
            return;
        }
        if (h.status != proto::HoldV2Status::ok) {
            if (_hello_req) {
                reply(*_hello_req, to_v1(h.status), proto::HoldHelloOk{});
                _hello_req.reset();
            }
            // Parts waiting for this session go again once one opens.
            return;
        }
        if (_hello_req) {
            _open = true;
            reply(*_hello_req, proto::HoldStatus::ok,
                  proto::HoldHelloOk{_layout.block_size, _layout.capacity_blocks, 0});
            _hello_req.reset();
        }
        auto held = std::move(_held);
        _held.clear();
        for (const auto& key : held) {
            send_part(key.first, key.second);
        }
    }

    auto block(const proto::HoldFrame& f) -> void {
        const auto& h = f.header;
        if (!_open || h.volume_id != _volume || h.attachment_id != _attachment ||
            h.generation != _generation) {
            reply(h, proto::HoldStatus::bad_request);
            return;
        }
        auto parts = split_at_stripe_units(_layout, h.lba, h.blocks);
        if (!parts) {
            reply(h, proto::HoldStatus::range);
            return;
        }
        ++_stats.requests;
        const auto serial = ++_serial;
        auto& r = _requests[serial];
        r.header = h;
        r.parts = std::move(*parts);
        r.remaining = r.parts.size();
        r.deadline = clock::now() + _o.deadline;
        if (const auto* d = std::get_if<proto::BlockData>(&f.payload)) {
            r.data.assign(d->data.begin(), d->data.end());
            r.crcs.assign(d->crcs.begin(), d->crcs.end());
        } else if (h.opcode == proto::HoldOpcode::read) {
            r.data.resize(std::size_t{h.blocks} * _layout.block_size);
            r.crcs.resize(std::size_t{h.blocks} * proto::hold_block_crc_size);
        }
        // A part may be answered inside send_part (the Gateway answers some
        // refusals at once) and the request finished and erased with it, so
        // nothing here touches `r` after the first send.
        const auto n = r.parts.size();
        for (std::size_t i = 0; i < n; ++i) {
            send_part(serial, i);
        }
    }

    auto send_part(std::uint64_t serial, std::size_t index) -> void {
        const auto it = _requests.find(serial);
        if (it == _requests.end()) {
            return;
        }
        if (_hello_pending) {
            _held.emplace_back(serial, index);
            return;
        }
        auto& r = it->second;
        const auto& p = r.parts[index];
        const auto bs = _layout.block_size;
        proto::HoldV2Frame f;
        f.header.opcode =
            static_cast<proto::HoldV2Opcode>(static_cast<std::uint8_t>(r.header.opcode));
        f.header.flags = 0;
        f.header.request_id = ++_next_part;
        f.header.volume_id = _volume;
        f.header.epoch = _epoch2;
        f.header.attachment_id = _attachment;
        f.header.generation = _generation;
        f.header.blocks = p.blocks;
        f.header.lba = p.lba;
        f.header.group_id = p.group_id;
        if (r.header.opcode == proto::HoldOpcode::write) {
            f.payload = proto::BlockData{
                .block_size = bs,
                .crcs = std::span<const std::byte>(r.crcs).subspan(
                    std::size_t{p.first} * proto::hold_block_crc_size,
                    std::size_t{p.blocks} * proto::hold_block_crc_size),
                .data = std::span<const std::byte>(r.data).subspan(std::size_t{p.first} * bs,
                                                                   std::size_t{p.blocks} * bs),
            };
        }
        ++_stats.parts;
        _parts[f.header.request_id] = {serial, index};
        auto bytes = proto::encode_hold_v2_frame(f);
        if (!bytes || !_gw->on_frame(_v2, *bytes)) {
            _parts.erase(f.header.request_id);
            done_part(serial, proto::HoldStatus::bad_request);
        }
    }

    auto on_part(PartKey key, const proto::HoldV2Frame& f) -> void {
        using S2 = proto::HoldV2Status;
        const auto it = _requests.find(key.first);
        if (it == _requests.end()) {
            return;
        }
        auto& r = it->second;
        const auto status = f.header.status;
        const bool retry = status == S2::not_leader || status == S2::repairing ||
                           status == S2::unknown_group || status == S2::io_suspended;
        if (status == S2::stale_epoch && f.header.epoch > _epoch2) {
            if (const auto l = _layout_of(_volume)) {
                _layout = *l;
            }
            ++_stats.reopened;
            ++_stats.part_retries;
            open_v2(f.header.epoch);
            send_part(key.first, key.second);  // held until the new HELLO answers
            return;
        }
        if (retry && clock::now() + _o.retry < r.deadline) {
            ++_stats.part_retries;
            _later.emplace_back(clock::now() + _o.retry, key);
            return;
        }
        if (status == S2::ok && r.header.opcode == proto::HoldOpcode::read) {
            const auto& p = r.parts[key.second];
            const auto* d = std::get_if<proto::BlockData>(&f.payload);
            const auto bs = _layout.block_size;
            if (d == nullptr || d->data.size() != std::size_t{p.blocks} * bs ||
                d->crcs.size() != std::size_t{p.blocks} * proto::hold_block_crc_size) {
                done_part(key.first, proto::HoldStatus::io_error);
                return;
            }
            std::ranges::copy(
                d->data, r.data.begin() + static_cast<std::ptrdiff_t>(std::size_t{p.first} * bs));
            std::ranges::copy(
                d->crcs, r.crcs.begin() + static_cast<std::ptrdiff_t>(std::size_t{p.first} *
                                                                      proto::hold_block_crc_size));
        }
        done_part(key.first, to_v1(status));
    }

    auto done_part(std::uint64_t serial, proto::HoldStatus status) -> void {
        const auto it = _requests.find(serial);
        if (it == _requests.end()) {
            return;
        }
        auto& r = it->second;
        if (r.status == proto::HoldStatus::ok) {
            r.status = status;
        }
        if (--r.remaining != 0) {
            return;
        }
        const auto req = std::move(r);
        _requests.erase(it);
        if (req.status == proto::HoldStatus::ok && req.header.opcode == proto::HoldOpcode::read) {
            reply(req.header, proto::HoldStatus::ok,
                  proto::BlockData{
                      .block_size = _layout.block_size, .crcs = req.crcs, .data = req.data});
        } else {
            reply(req.header, req.status);
        }
    }

    Gateway* _gw;
    std::uint64_t _peer;
    Send _send;
    LayoutOf _layout_of;
    V1Options _o;
    std::shared_ptr<bool> _alive{std::make_shared<bool>(true)};

    bool _open{false};
    std::optional<proto::HoldHeader> _hello_req;
    std::uint64_t _volume{0};
    std::uint64_t _attachment{0};
    std::uint32_t _generation{0};
    proto::VolumeLayout _layout;

    Gateway::SessionId _v2{0};
    std::vector<Gateway::SessionId> _sessions;  // every one opened; closed with the translator
    std::uint64_t _epoch2{0};
    bool _hello_pending{false};
    std::vector<PartKey> _held;

    std::uint64_t _serial{0};
    std::uint64_t _next_part{0};
    std::map<std::uint64_t, Request> _requests;
    std::map<std::uint64_t, PartKey> _parts;  // version 2 request id -> part
    std::deque<std::pair<clock::time_point, PartKey>> _later;
    V1Stats _stats;
};

}  // namespace kythira::khold
