// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The gateway function, co-located (.kiro/specs/khold-block-service/ task
// 9; design "Gateway and the co-located path", "Hold wire protocol version
// 2", "Error handling"; Requirements 11.3, 11.4, 13.1, 13.2, 14.2 and
// 16.4).
//
// The gateway terminates hold wire version 2 sessions on a node and hands
// each part to the stripe group it names when this node leads it, in
// process (LocalGroup), with no extra hop. It owns no durable state.
//
//   - Sessions. The first frame of a session is HELLO. Who may open one
//     follows Requirement 16.2, judged against the newest layout any local
//     member of the volume has applied, with `peer_server` taken from the
//     session's TLS certificate (task 13): an initiator only for a current
//     attachment of that server, with its generation (`fenced` otherwise);
//     a gateway only if the layout names it; a copier only from a server
//     the layout names (a member or a gateway).
//     The answer is HELLO_OK with the volume's geometry, or a status.
//   - Attachment checks. Every request of an initiator session carries the
//     session's attachment and generation; a new generation needs a new
//     session. Only copier sessions send hydrate writes, and besides
//     those they only read (the source side of a mirror migration's copy,
//     task 18). The group then checks epoch, attachment, generation
//     and read-only against its applied layout.
//   - Per-attachment QoS (Requirement 13.1): token buckets with the
//     volume's whole limit per attachment of an initiator session, in
//     units of up to 256 KiB; the group adds its own per-group share.
//   - REDIRECTs only to layout members. A member that does not lead
//     answers `not_leader` with the leader it knows, but names it only if
//     the group's applied layout lists that server for the group;
//     otherwise the redirect says "unknown" (leader_server 0).
//   - Per-volume fair queueing (Requirement 13.2): parts wait in a
//     deficit round robin over volumes, tenant parts strictly before
//     background ones (copier hydrates now; rebuild, region copy and scrub
//     traffic later), and at most `max_in_flight` parts are with the
//     groups at once.
//   - Splitting at stripe units: `split_at_stripe_units` cuts a
//     volume-relative request into per-group parts. Version 2 initiators
//     split for themselves, so a co-located gateway receives parts; the
//     version 1 translation of task 14 splits here.
//
// Threading: like LocalGroup, everything runs on the node's driving
// thread; responses go out through each session's `Send`.

#include "kythira/khold/khold_proto.hpp"
#include "kythira/khold/local_group.hpp"
#include "kythira/khold/stripe_group.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::khold {

// ---------------------------------------------------------------------------
// Splitting at stripe units (design "Striping").

struct StripePart {
    std::uint64_t group_id{0};
    std::uint64_t lba{0};     // volume-relative
    std::uint32_t blocks{0};  // inside one stripe unit
    std::uint32_t first{0};   // offset, in blocks, within the request
    friend constexpr auto operator==(const StripePart&, const StripePart&) -> bool = default;
};

// The parts of `blocks` blocks at volume `lba`, in order, or nullopt when
// the range is empty or past the capacity, or the layout has no groups
// (HoldV2Status::range).
[[nodiscard]] inline auto split_at_stripe_units(const proto::VolumeLayout& l, std::uint64_t lba,
                                                std::uint32_t blocks)
    -> std::optional<std::vector<StripePart>> {
    if (blocks == 0 || l.groups.empty() || l.block_size == 0 || l.stripe_unit < l.block_size ||
        lba >= l.capacity_blocks || blocks > l.capacity_blocks - lba) {
        return std::nullopt;
    }
    const std::uint64_t unit_blocks = l.stripe_unit / l.block_size;
    std::vector<StripePart> parts;
    std::uint32_t done = 0;
    while (done < blocks) {
        const auto at = lba + done;
        const auto unit = at / unit_blocks;
        const auto room = unit_blocks - (at % unit_blocks);
        const auto n = static_cast<std::uint32_t>(std::min<std::uint64_t>(room, blocks - done));
        parts.push_back({l.groups[unit % l.groups.size()].group_id, at, n, done});
        done += n;
    }
    return parts;
}

// ---------------------------------------------------------------------------
// Per-volume fair queueing (Requirement 13.2).

enum class Lane : std::uint8_t {
    tenant,      // guest I/O
    background,  // copier hydrates, later rebuild, region copy and scrub
};

// Deficit round robin over volumes, one ring per lane; the tenant lane is
// always served first. Costs are in 256 KiB units (a part is at most
// 4 MiB, 16 units, which is the quantum, so every turn serves at least
// one part).
template<typename T> class FairQueue {
public:
    static constexpr std::uint64_t quantum = 16;

    auto push(std::uint64_t volume, Lane lane, std::uint64_t cost, T item) -> void {
        auto& l = _lanes[static_cast<std::size_t>(lane)];
        auto& q = l.queues[volume];
        if (q.empty()) {
            l.ring.push_back(volume);
        }
        q.push_back({std::max<std::uint64_t>(cost, 1), std::move(item)});
        ++_size;
    }

    [[nodiscard]] auto pop() -> std::optional<T> {
        for (auto& l : _lanes) {
            while (!l.ring.empty()) {
                const auto v = l.ring.front();
                auto& q = l.queues[v];
                if (!l.granted) {
                    l.deficit[v] += quantum;
                    l.granted = true;
                }
                if (q.front().cost <= l.deficit[v]) {
                    l.deficit[v] -= q.front().cost;
                    T item = std::move(q.front().item);
                    q.pop_front();
                    --_size;
                    if (q.empty()) {
                        l.queues.erase(v);
                        l.deficit.erase(v);
                        l.ring.pop_front();
                        l.granted = false;
                    }
                    return item;
                }
                l.ring.pop_front();  // its turn is over
                l.ring.push_back(v);
                l.granted = false;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _size; }
    [[nodiscard]] auto empty() const noexcept -> bool { return _size == 0; }

private:
    struct Entry {
        std::uint64_t cost{1};
        T item;
    };
    struct LaneState {
        std::map<std::uint64_t, std::deque<Entry>> queues;
        std::map<std::uint64_t, std::uint64_t> deficit;
        std::deque<std::uint64_t> ring;
        bool granted{false};  // the ring's head has had this turn's quantum
    };
    std::array<LaneState, 2> _lanes;
    std::size_t _size{0};
};

// The part's cost in 256 KiB units; a zero or discard counts one.
[[nodiscard]] inline auto io_units(const proto::HoldV2Header& h, std::uint32_t block_size) noexcept
    -> std::uint64_t {
    if (h.opcode != proto::HoldV2Opcode::read && h.opcode != proto::HoldV2Opcode::write) {
        return 1;
    }
    const auto bytes = std::uint64_t{h.blocks} * block_size;
    return std::max<std::uint64_t>(1, (bytes + GroupQos::unit_bytes - 1) / GroupQos::unit_bytes);
}

// ---------------------------------------------------------------------------
// The gateway.

struct GatewayOptions {
    std::size_t max_in_flight{256};  // parts with the groups at once
    std::size_t max_queued{8192};    // beyond this, parts answer `throttled`
};

enum class GatewayError : std::uint8_t {
    malformed,       // the frame did not decode: close the connection
    response_frame,  // a peer sent a response: close the connection
    no_session,
};

class Gateway {
public:
    using clock = std::chrono::steady_clock;
    using Send = std::function<void(std::vector<std::byte>)>;
    using SessionId = std::uint64_t;

    explicit Gateway(GatewayOptions options = {}) : _options{options} {}

    // ── local groups ───────────────────────────────────────────────────────

    auto add_group(std::shared_ptr<LocalGroup> group) -> void {
        const auto id = group->group_id();
        _groups[id] = std::move(group);
    }
    auto remove_group(std::uint64_t group_id) -> void { _groups.erase(group_id); }
    [[nodiscard]] auto group(std::uint64_t group_id) const -> std::shared_ptr<LocalGroup> {
        const auto it = _groups.find(group_id);
        return it == _groups.end() ? nullptr : it->second;
    }

    // The newest layout of `volume_id` any local member has applied.
    [[nodiscard]] auto volume_layout(std::uint64_t volume_id) const
        -> std::optional<proto::VolumeLayout> {
        std::optional<proto::VolumeLayout> best;
        for (const auto& [id, g] : _groups) {
            auto l = g->layout();
            if (l && l->volume_id == volume_id && (!best || l->epoch > best->epoch)) {
                best = std::move(l);
            }
        }
        return best;
    }

    // ── sessions ───────────────────────────────────────────────────────────

    // A connection whose TLS peer certificate names `peer_server`.
    auto open_session(std::uint64_t peer_server, Send send) -> SessionId {
        const auto id = ++_next_session;
        _sessions[id] = Session{.peer_server = peer_server, .send = std::move(send)};
        return id;
    }
    // Parts already with a group still complete; their answers are dropped.
    auto close_session(SessionId id) -> void { _sessions.erase(id); }
    [[nodiscard]] auto session_count() const noexcept -> std::size_t { return _sessions.size(); }

    // One frame from a session. An error means the connection must close.
    auto on_frame(SessionId id, std::span<const std::byte> bytes)
        -> std::expected<void, GatewayError> {
        auto it = _sessions.find(id);
        if (it == _sessions.end()) {
            return std::unexpected(GatewayError::no_session);
        }
        auto frame = proto::decode_hold_v2_frame(bytes);
        if (!frame) {
            return std::unexpected(GatewayError::malformed);
        }
        if (proto::is_response(frame->header)) {
            return std::unexpected(GatewayError::response_frame);
        }
        handle(id, it->second, *frame);
        return {};
    }

    // One turn of the driving loop: the groups' turns, then dispatch.
    auto tick() -> void {
        for (const auto& [id, g] : _groups) {
            g->tick();
        }
        dispatch();
    }

    [[nodiscard]] auto in_flight() const noexcept -> std::size_t { return _in_flight; }
    // Responses that did not encode (always a bug; never sent).
    [[nodiscard]] auto unencodable() const noexcept -> std::uint64_t { return _unencodable; }
    // Second answers for one part, dropped (always a group's bug).
    [[nodiscard]] auto duplicate_answers() const noexcept -> std::uint64_t {
        return _duplicate_answers;
    }
    [[nodiscard]] auto queued() const noexcept -> std::size_t { return _queue.size(); }

private:
    struct Session {
        std::uint64_t peer_server{0};
        Send send;
        bool open{false};
        proto::HoldV2Role role{proto::HoldV2Role::initiator};
        std::uint64_t volume_id{0};
        std::uint64_t attachment_id{0};
        std::uint32_t generation{0};
    };

    struct Pending {
        SessionId session{0};
        std::shared_ptr<LocalGroup> group;
        Part part;
    };

    struct AttachmentBuckets {
        std::uint64_t epoch{0};
        GroupQos qos;
    };

    static auto respond(proto::HoldV2Header h, proto::HoldV2Status status,
                        proto::HoldV2Payload payload = std::monostate{}) -> std::vector<std::byte> {
        h.flags = proto::hold_flags::response;
        h.status = status;
        auto bytes = proto::encode_hold_v2_frame({.header = h, .payload = std::move(payload)});
        return bytes ? std::move(*bytes) : std::vector<std::byte>{};
    }

    // Sends a response; one that does not encode (a bug here, never the
    // peer's doing) is counted and not sent.
    auto send(Session& s, const proto::HoldV2Header& h, proto::HoldV2Status status,
              proto::HoldV2Payload payload = std::monostate{}) -> void {
        auto bytes = respond(h, status, std::move(payload));
        if (bytes.empty()) {
            ++_unencodable;
            return;
        }
        s.send(std::move(bytes));
    }
    auto reply(Session& s, const proto::HoldV2Header& h, proto::HoldV2Status status) -> void {
        send(s, h, status);
    }

    auto handle(SessionId id, Session& s, const proto::HoldV2Frame& f) -> void {
        const auto& h = f.header;
        switch (h.opcode) {
            case proto::HoldV2Opcode::hello:
                hello(s, h, std::get<proto::HoldV2Hello>(f.payload));
                return;
            case proto::HoldV2Opcode::ping:
            case proto::HoldV2Opcode::flush:
                // Every acknowledged write is already durable on the
                // group's in-sync replicas, so FLUSH has nothing to wait for.
                reply(s, h, s.open ? proto::HoldV2Status::ok : proto::HoldV2Status::bad_request);
                return;
            case proto::HoldV2Opcode::read:
            case proto::HoldV2Opcode::write:
            case proto::HoldV2Opcode::write_zeroes:
            case proto::HoldV2Opcode::discard:
                block(id, s, f);
                return;
            default:
                reply(s, h, proto::HoldV2Status::bad_request);
                return;
        }
    }

    auto hello(Session& s, proto::HoldV2Header h, const proto::HoldV2Hello& hello) -> void {
        using S = proto::HoldV2Status;
        h.opcode = proto::HoldV2Opcode::hello_ok;  // every answer, refusals included
        if (s.open) {
            reply(s, h, S::bad_request);
            return;
        }
        const auto l = volume_layout(h.volume_id);
        if (!l) {
            reply(s, h, S::unknown_volume);
            return;
        }
        if (h.epoch != l->epoch) {
            if (l->epoch > h.epoch) {
                h.epoch = l->epoch;  // the sender is behind: tell it how far
            }
            reply(s, h, S::stale_epoch);
            return;
        }
        if (const auto refused = admit_peer(*l, s.peer_server, hello.role, h)) {
            reply(s, h, *refused);
            return;
        }
        s.open = true;
        s.role = hello.role;
        s.volume_id = h.volume_id;
        s.attachment_id = h.attachment_id;
        s.generation = h.generation;
        send(s, h, S::ok,
             proto::HoldV2HelloOk{
                 .block_size = l->block_size,
                 .capacity_blocks = l->capacity_blocks,
                 .stripe_unit = l->stripe_unit,
                 .stripe_width = static_cast<std::uint16_t>(l->groups.size()),
             });
    }

    // Requirement 16.2: who may open a session for this volume.
    [[nodiscard]] static auto admit_peer(const proto::VolumeLayout& l, std::uint64_t peer,
                                         proto::HoldV2Role role, const proto::HoldV2Header& h)
        -> std::optional<proto::HoldV2Status> {
        using S = proto::HoldV2Status;
        const auto names_gateway = std::ranges::any_of(
            l.gateways, [&](const proto::LayoutGateway& g) { return g.server_id == peer; });
        const auto names_member = std::ranges::any_of(l.groups, [&](const proto::StripeGroup& g) {
            return std::ranges::any_of(
                g.members, [&](const proto::LayoutMember& m) { return m.server_id == peer; });
        });
        switch (role) {
            case proto::HoldV2Role::initiator: {
                const auto a = std::ranges::find(l.attachments, h.attachment_id,
                                                 &proto::VolumeAttachment::attachment_id);
                if (h.attachment_id == 0 || a == l.attachments.end() ||
                    a->generation != h.generation) {
                    return S::fenced;
                }
                if (a->server_id != peer) {
                    return S::bad_request;
                }
                return std::nullopt;
            }
            case proto::HoldV2Role::gateway:
                return h.attachment_id == 0 && names_gateway ? std::nullopt
                                                             : std::optional{S::bad_request};
            case proto::HoldV2Role::copier:
                return h.attachment_id == 0 && (names_member || names_gateway)
                           ? std::nullopt
                           : std::optional{S::bad_request};
        }
        return S::bad_request;
    }

    auto block(SessionId id, Session& s, const proto::HoldV2Frame& f) -> void {
        using S = proto::HoldV2Status;
        const auto& h = f.header;
        const bool hydrate = (h.flags & proto::hold_flags::hydrate) != 0;
        if (!s.open || h.volume_id != s.volume_id) {
            reply(s, h, S::bad_request);
            return;
        }
        if (s.role == proto::HoldV2Role::initiator &&
            (h.attachment_id != s.attachment_id || h.generation != s.generation)) {
            reply(s, h, S::bad_request);
            return;
        }
        // Copiers hydrate, and only copiers; besides that they only read
        // (the source of a mirror migration's copy, task 18).
        const bool copier = s.role == proto::HoldV2Role::copier;
        if ((hydrate && (!copier || h.opcode != proto::HoldV2Opcode::write)) ||
            (copier && !hydrate && h.opcode != proto::HoldV2Opcode::read)) {
            reply(s, h, S::bad_request);
            return;
        }
        auto g = group(h.group_id);
        if (!g) {
            reply(s, h, S::unknown_group);
            return;
        }
        const auto lead = g->leadership();
        if (!lead.leading) {
            redirect(s, h, *g, lead);
            return;
        }
        const auto l = g->layout();
        if (!l || l->volume_id != h.volume_id) {
            reply(s, h, S::unknown_group);
            return;
        }
        if (s.role == proto::HoldV2Role::initiator &&
            !attachment_admit(*l, h, std::uint64_t{h.blocks} * l->block_size)) {
            reply(s, h, S::throttled);
            return;
        }
        if (_queue.size() >= _options.max_queued) {
            reply(s, h, S::throttled);
            return;
        }
        Part part{h, {}, {}};
        if (const auto* d = std::get_if<proto::BlockData>(&f.payload)) {
            part.data.assign(d->data.begin(), d->data.end());
            part.crcs.reserve(h.blocks);
            for (std::size_t i = 0; i + proto::hold_block_crc_size <= d->crcs.size();
                 i += proto::hold_block_crc_size) {
                std::uint32_t c = 0;
                for (std::size_t b = 0; b < proto::hold_block_crc_size; ++b) {
                    c |= std::to_integer<std::uint32_t>(d->crcs[i + b]) << (8U * b);
                }
                part.crcs.push_back(c);
            }
        }
        const auto lane = s.role == proto::HoldV2Role::copier ? Lane::background : Lane::tenant;
        _queue.push(h.volume_id, lane, io_units(h, l->block_size),
                    Pending{id, std::move(g), std::move(part)});
        dispatch();
    }

    // A redirect names the leader only if the group's applied layout lists
    // that server for the group (design "Hold wire protocol version 2").
    auto redirect(Session& s, proto::HoldV2Header h, const LocalGroup& g, const Leadership& lead)
        -> void {
        proto::HoldV2Redirect r;
        if (lead.leader_server != 0) {
            if (const auto l = g.layout()) {
                const auto grp =
                    std::ranges::find(l->groups, h.group_id, &proto::StripeGroup::group_id);
                if (grp != l->groups.end()) {
                    const auto m = std::ranges::find(grp->members, lead.leader_server,
                                                     &proto::LayoutMember::server_id);
                    if (m != grp->members.end() && m->kind != proto::MemberKind::witness) {
                        r = {m->server_id, m->endpoint, m->port, lead.term};
                    }
                }
            }
        }
        h.opcode = proto::HoldV2Opcode::redirect;
        h.lba = 0;  // a redirect is not a block opcode: it echoes the group only
        h.blocks = 0;
        h.term = lead.term;
        send(s, h, proto::HoldV2Status::not_leader, r);
    }

    [[nodiscard]] auto attachment_admit(const proto::VolumeLayout& l, const proto::HoldV2Header& h,
                                        std::uint64_t bytes) -> bool {
        auto& b = _attachments[{h.volume_id, h.attachment_id}];
        const auto now = clock::now();
        if (b.epoch != l.epoch) {
            b.epoch = l.epoch;
            b.qos.configure(l.qos, 1.0, now);
        }
        const bool counts =
            h.opcode == proto::HoldV2Opcode::read || h.opcode == proto::HoldV2Opcode::write;
        return !b.qos.admit(now, counts ? bytes : 0).has_value();
    }

    auto dispatch() -> void {
        if (_dispatching) {
            return;  // a part answered inside serve(): the outer loop goes on
        }
        _dispatching = true;
        while (_in_flight < _options.max_in_flight) {
            auto p = _queue.pop();
            if (!p) {
                break;
            }
            ++_in_flight;
            const auto session = p->session;
            const auto header = p->part.header;
            // A group may answer after the gateway is gone (its owner
            // tears both down): the answer is then dropped.
            // A part is answered once. A group that answered twice used
            // to count the part out of `_in_flight` twice: the counter
            // wrapped below zero, the loop above never ran again, and the
            // gateway queued every later part for good (a forward link
            // that reported a refused HELLO and then the part's own
            // answer, khold_node_server_test). A second answer is dropped
            // and counted.
            p->group->serve(std::move(p->part),
                            [this, life = std::weak_ptr<const int>{_life}, session, header,
                             answered = std::make_shared<bool>(false)](PartResult r) {
                                if (life.expired()) {
                                    return;
                                }
                                if (*answered) {
                                    ++_duplicate_answers;
                                    return;
                                }
                                *answered = true;
                                --_in_flight;
                                finish(session, header, std::move(r));
                            });
        }
        _dispatching = false;
    }

    auto finish(SessionId id, proto::HoldV2Header h, PartResult r) -> void {
        const auto it = _sessions.find(id);
        if (it != _sessions.end()) {
            h.term = r.term;
            if (r.status == proto::HoldV2Status::not_leader) {
                if (auto g = group(h.group_id)) {
                    redirect(it->second, h, *g, g->leadership());
                }
            } else if (r.status == proto::HoldV2Status::ok &&
                       h.opcode == proto::HoldV2Opcode::read) {
                // BlockData holds spans: these buffers outlive the encode.
                std::vector<std::byte> crcs(r.crcs.size() * proto::hold_block_crc_size);
                for (std::size_t i = 0; i < r.crcs.size(); ++i) {
                    for (std::size_t b = 0; b < proto::hold_block_crc_size; ++b) {
                        crcs[(i * proto::hold_block_crc_size) + b] =
                            std::byte{static_cast<std::uint8_t>(r.crcs[i] >> (8U * b))};
                    }
                }
                const auto bs =
                    h.blocks == 0 ? 0U : static_cast<std::uint32_t>(r.data.size() / h.blocks);
                send(it->second, h, r.status,
                     proto::BlockData{.block_size = bs, .crcs = crcs, .data = r.data});
            } else {
                if (r.status == proto::HoldV2Status::stale_epoch) {
                    if (auto g = group(h.group_id)) {
                        if (const auto l = g->layout(); l && l->epoch > h.epoch) {
                            h.epoch = l->epoch;
                        }
                    }
                }
                reply(it->second, h, r.status);
            }
        }
        dispatch();
    }

    std::shared_ptr<const int> _life{std::make_shared<const int>(0)};
    GatewayOptions _options;
    std::map<std::uint64_t, std::shared_ptr<LocalGroup>> _groups;
    std::map<SessionId, Session> _sessions;
    std::map<std::pair<std::uint64_t, std::uint64_t>, AttachmentBuckets> _attachments;
    FairQueue<Pending> _queue;
    SessionId _next_session{0};
    std::size_t _in_flight{0};
    std::uint64_t _unencodable{0};
    std::uint64_t _duplicate_answers{0};
    bool _dispatching{false};
};

}  // namespace kythira::khold
