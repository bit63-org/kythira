// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_network_publisher.hpp
/// @brief Brings servers' outboxes in line with the network group's
///        committed state (`.kiro/specs/ec2-compatible-api/` task 10,
///        Requirements 11.9-11.12): `CREATE_NETWORK` / `DELETE_NETWORK`,
///        each member's signed `VpcConfig` and `MapUpdate`, and every
///        VTEP's `TunnelPeers`.
///
/// The publisher is the leader-side step that follows a network-group
/// commit. Everything it writes is idempotent, so it can run again after
/// any crash or leader change and converge on the same outboxes:
///
/// - frames are full snapshots stored by version (`store_frame` keeps the
///   newest per key and treats the same version with the same bytes as
///   done), and Ed25519 is deterministic, so a re-signed frame matches;
/// - commands are recorded with an origin naming the VNI and the version
///   they belong to (`net/<vni>/create/<map_version>`,
///   `net/<vni>/delete/<map_version>`), and `record_command` returns the
///   recorded one for an origin it already holds;
/// - the server's expected networks (`set_expected`) change only after the
///   command is recorded, so a crash in between re-records nothing new and
///   never leaves a member without its `CREATE_NETWORK`.
///
/// ### One VPC
///
/// `publish_vpc` takes a VNI and the servers to look at: the members the
/// group's result named, and any server whose expected state still holds
/// the VNI (a member that left, or every member of a deleted VPC). For a
/// member it records `CREATE_NETWORK` when its expected state lacks the
/// VNI, then stores the `VpcConfig`, the `SecurityPolicy` and then the
/// `MapUpdate`; the outbox sends frames in key order, and `n/<vni>/config`
/// sorts before `n/<vni>/groups` before `n/<vni>/map`, so a subnet is
/// never mapped before it is configured, nor an enforced interface before
/// its groups. For
/// a server that left it drops the VNI's frames and records
/// `DELETE_NETWORK`. Then it signs what the server's outbox has pending.
///
/// ### TunnelPeers
///
/// A VTEP's peers are the other VTEPs it shares a VNI with: the VTEPs of
/// the servers that hold an interface in any VPC the VTEP's server holds
/// one in. Each peer is listed with the WireGuard key its helm reported in
/// its inventory; a peer that has not reported a key, or that does not
/// speak WireGuard, is left out until it does (PSP is not built). The frame
/// is a full snapshot with a version per (server, VTEP): the publisher
/// stores a new version only when the peer set changed, comparing against
/// the stored frame's signed bytes, so no extra state is kept. A VTEP that
/// lost its last peer gets an empty frame, never a stale one.
///
/// Retirement (ec2-controller-scale Requirement 4.2, task 5): a VTEP whose
/// inventory sets `certified`, and every one of whose peers does too, gets
/// no new TunnelPeers: its role admits peers by their `VtepCredential`.
/// The stored frame stays as it is (the link sent it already); when any of
/// them stops setting the flag the next pass builds the frame again: a new
/// version if the peers changed meanwhile, else the stored one stands.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_network_frames.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>

#include "helm/mailbox.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"
#include "proto/tunnel_peers.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// What the publisher needs from the data layer.
struct network_publish_context {
    server_group_propose _propose{};  ///< to the group of the server named
    server_group_read _read{};
    std::function<std::optional<signing_key>()> _signing_key{};
    signer* _signer = nullptr;
    network_frame_config _frames{};
};

/// What one pass did, for the caller's logs and the tests.
struct publish_report {
    std::size_t _frames = 0;    ///< frames stored (new versions)
    std::size_t _commands = 0;  ///< commands recorded
    std::size_t _dropped = 0;   ///< servers whose frames for the VNI were dropped
    /// VTEPs left without a new TunnelPeers because it and every VTEP it
    /// shares a VNI with hold certified credentials (ec2-controller-scale
    /// Requirement 4.2): they find peers by credential instead.
    std::size_t _retired = 0;
    /// Servers the pass could not finish (unreadable, a refused or
    /// unanswered proposal, no signing key): run it again.
    std::set<std::uint64_t> _retry{};
};

[[nodiscard]] inline auto tunnel_frame_key(const ipv6_address& vtep) -> std::string {
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out = "t/";
    for (const auto b : vtep) {
        out.push_back(hex[b >> 4U]);
        out.push_back(hex[b & 0xFU]);
    }
    return out;
}

class network_publisher {
public:
    explicit network_publisher(network_publish_context ctx) : _ctx{std::move(ctx)} {}

    /// Brings `servers` in line with the VPC of `vni` (absent: deleted).
    auto publish_vpc(const network_state_machine& sm, std::uint32_t vni,
                     const std::set<std::uint64_t>& servers) -> publish_report {
        publish_report out;
        const vpc_record* vpc = nullptr;
        for (const auto& [_, v] : sm.vpcs()) {
            if (v._vni == vni) {
                vpc = &v;
            }
        }
        std::set<std::uint64_t> members;
        if (vpc != nullptr) {
            const auto m = sm.members(*vpc);
            members.insert(m.begin(), m.end());
        }
        const auto key = _ctx._signing_key ? _ctx._signing_key() : std::nullopt;
        for (const auto server : servers) {
            const auto rec = _ctx._read(server);
            if (!rec || !key || _ctx._signer == nullptr) {
                out._retry.insert(server);
                continue;
            }
            const bool ok =
                members.contains(server) ? join(sm, *vpc, *rec, *key, out) : leave(vni, *rec, out);
            if (!ok) {
                out._retry.insert(server);
                continue;
            }
            if (const auto now = _ctx._read(server)) {
                (void)sign_pending(*_ctx._signer, *key, *now, _ctx._propose);
            }
        }
        return out;
    }

    /// Stores each VTEP of `servers` its current peers.
    auto publish_tunnel_peers(const network_state_machine& sm,
                              const std::set<std::uint64_t>& servers) -> publish_report {
        publish_report out;
        const auto key = _ctx._signing_key ? _ctx._signing_key() : std::nullopt;
        if (!key || _ctx._signer == nullptr) {
            out._retry = servers;
            return out;
        }
        const auto vteps = vteps_by_vpc(sm);
        std::map<std::uint64_t, std::optional<ak::proto::Inventory>> inventories;
        const auto inventory = [&](std::uint64_t s) -> const std::optional<ak::proto::Inventory>& {
            auto it = inventories.find(s);
            if (it == inventories.end()) {
                it = inventories.emplace(s, read_inventory(s)).first;
            }
            return it->second;
        };
        for (const auto server : servers) {
            const auto rec = _ctx._read(server);
            if (!rec) {
                out._retry.insert(server);
                continue;
            }
            // The server's VTEPs with interfaces, and those with a stored
            // frame (they may have lost their last peer).
            std::map<ipv6_address, std::set<ipv6_address>> peers;
            for (const auto& [vpc, list] : vteps) {
                for (const auto& [s, vtep] : list) {
                    if (s != server) {
                        continue;
                    }
                    auto& mine = peers[vtep];
                    for (const auto& [other_server, other] : list) {
                        if (other != vtep) {
                            mine.insert(other);
                        }
                    }
                }
            }
            for (const auto& [k, f] : rec->_frames) {
                if (k.starts_with("t/") &&
                    f._type == static_cast<std::uint16_t>(ak::proto::RecordType::tunnel_peers)) {
                    if (const auto decoded = ak::proto::decode_tunnel_peers(f._payload)) {
                        ipv6_address a{};
                        std::ranges::transform(decoded->vtep, a.begin(), [](std::byte b) {
                            return std::to_integer<std::uint8_t>(b);
                        });
                        peers.try_emplace(a);
                    }
                }
            }
            for (const auto& [vtep, others] : peers) {
                if (!store_tunnel_peers(*rec, vtep, others, *key, inventory, vteps, out)) {
                    out._retry.insert(server);
                }
            }
        }
        return out;
    }

    /// The servers that hold an interface in a VPC shared with `servers`,
    /// `servers` included: whose peers a change on `servers` can move.
    [[nodiscard]] static auto tunnel_neighbours(const network_state_machine& sm,
                                                const std::set<std::uint64_t>& servers)
        -> std::set<std::uint64_t> {
        std::set<std::uint64_t> out = servers;
        for (const auto& [_, v] : sm.vpcs()) {
            const auto m = sm.members(v);
            if (std::ranges::any_of(m, [&](std::uint64_t s) { return servers.contains(s); })) {
                out.insert(m.begin(), m.end());
            }
        }
        return out;
    }

private:
    using vtep_list = std::set<std::pair<std::uint64_t, ipv6_address>>;  ///< (server, VTEP)

    network_publish_context _ctx;

    [[nodiscard]] auto propose(std::uint64_t server, const server_command& c) const -> bool {
        const auto r = _ctx._propose(server, encode_command(c));
        return r && decode_server_result(*r)._status == server_group_status::ok;
    }

    /// Records a command once per origin.
    auto record(const server_record& rec, ak::helm::mailbox::Type type, std::vector<std::byte> body,
                std::string origin, publish_report& out) const -> bool {
        const bool held =
            std::ranges::any_of(rec._commands,
                                [&](const auto& kv) { return kv.second._origin == origin; }) ||
            std::ranges::any_of(rec._outcomes, [&](const auto& o) { return o._origin == origin; });
        if (held) {
            return true;
        }
        if (!propose(rec._server_id,
                     record_command_command{._server_id = rec._server_id,
                                            ._type = static_cast<std::uint16_t>(type),
                                            ._body = std::move(body),
                                            ._origin = std::move(origin)})) {
            return false;
        }
        ++out._commands;
        return true;
    }

    /// Signs and stores one frame unless the outbox already holds that
    /// version.
    auto store(const server_record& rec, const std::string& frame_key, ak::proto::RecordType type,
               std::uint64_t version, std::optional<std::vector<std::byte>> unsigned_frame,
               const signing_key& key, publish_report& out) const -> bool {
        if (const auto it = rec._frames.find(frame_key);
            it != rec._frames.end() && it->second._version >= version) {
            return true;
        }
        if (!unsigned_frame) {
            return false;
        }
        auto signed_frame = sign_frame(*_ctx._signer, key, std::move(*unsigned_frame));
        if (!signed_frame) {
            return false;
        }
        if (!propose(rec._server_id, store_frame_command{._server_id = rec._server_id,
                                                         ._key = frame_key,
                                                         ._type = static_cast<std::uint16_t>(type),
                                                         ._version = version,
                                                         ._key_id = key._key_id,
                                                         ._payload = std::move(*signed_frame)})) {
            return false;
        }
        ++out._frames;
        return true;
    }

    auto join(const network_state_machine& sm, const vpc_record& v, const server_record& rec,
              const signing_key& key, publish_report& out) const -> bool {
        namespace mb = ak::helm::mailbox;
        namespace p = ak::proto;
        const auto server = rec._server_id;
        if (!rec._expected._networks.contains(v._vni)) {
            if (!record(
                    rec, mb::Type::create_network,
                    mb::encode_body(mb::CreateNetwork{.vni = v._vni}),
                    "net/" + std::to_string(v._vni) + "/create/" + std::to_string(v._map_version),
                    out)) {
                return false;
            }
        }
        if (!store(rec, network_frame_key(v._vni, "config"), p::RecordType::vpc_config,
                   v._config_version,
                   encode_vpc_config_for(sm, v, server, key._key_id, _ctx._frames), key, out)) {
            return false;
        }
        // The groups before the map that marks interfaces enforced; a VPC
        // from before security groups has no policy frame.
        if (auto policy = encode_security_policy_for(sm, v, server, key._key_id);
            policy &&
            !store(rec, network_frame_key(v._vni, "groups"), p::RecordType::security_policy,
                   v._policy_version, std::move(policy), key, out)) {
            return false;
        }
        if (!store(rec, network_frame_key(v._vni, "map"), p::RecordType::map_update, v._map_version,
                   encode_map_update_for(sm, v, server, key._key_id), key, out)) {
            return false;
        }
        if (const auto it = rec._expected._networks.find(v._vni);
            it == rec._expected._networks.end() || it->second != v._map_version) {
            auto expected = rec._expected;
            expected._networks[v._vni] = v._map_version;
            return propose(server,
                           set_expected_command{._server_id = server, ._expected = expected});
        }
        return true;
    }

    auto leave(std::uint32_t vni, const server_record& rec, publish_report& out) const -> bool {
        namespace mb = ak::helm::mailbox;
        const auto server = rec._server_id;
        const auto prefix = "n/" + std::to_string(vni) + "/";
        const bool has_frames = std::ranges::any_of(
            rec._frames, [&](const auto& kv) { return kv.first.starts_with(prefix); });
        if (has_frames) {
            if (!propose(server, drop_frames_command{._server_id = server, ._prefix = prefix})) {
                return false;
            }
            ++out._dropped;
        }
        const auto it = rec._expected._networks.find(vni);
        if (it == rec._expected._networks.end()) {
            return true;  // never joined, or already left
        }
        if (!record(rec, mb::Type::delete_network, mb::encode_body(mb::DeleteNetwork{.vni = vni}),
                    "net/" + std::to_string(vni) + "/delete/" + std::to_string(it->second), out)) {
            return false;
        }
        auto expected = rec._expected;
        expected._networks.erase(vni);
        return propose(server, set_expected_command{._server_id = server, ._expected = expected});
    }

    [[nodiscard]] auto read_inventory(std::uint64_t server) const
        -> std::optional<ak::proto::Inventory> {
        const auto rec = _ctx._read(server);
        if (!rec || rec->_inventory.empty()) {
            return std::nullopt;
        }
        auto rep = ak::proto::decode_report(rec->_inventory);
        if (!rep || !std::holds_alternative<ak::proto::Inventory>(rep->body)) {
            return std::nullopt;
        }
        return std::get<ak::proto::Inventory>(rep->body);
    }

    /// Every VPC's attached (server, VTEP) pairs.
    [[nodiscard]] static auto vteps_by_vpc(const network_state_machine& sm)
        -> std::map<std::uint64_t, vtep_list> {
        std::map<std::uint64_t, vtep_list> out;
        for (const auto& [_, i] : sm.interfaces()) {
            if (i._attachment) {
                out[i._vpc_id].emplace(i._attachment->_server_id, i._attachment->_vtep);
            }
        }
        return out;
    }

    /// The VTEP's inventory entry sets `certified` (with a WireGuard key,
    /// which the flag needs).
    [[nodiscard]] static auto certified(const std::optional<ak::proto::Inventory>& inv,
                                        const ipv6_address& vtep) -> bool {
        namespace p = ak::proto;
        if (!inv) {
            return false;
        }
        for (std::size_t n = 0; n < inv->vteps.size() && n < inv->tunnels.size(); ++n) {
            if (std::ranges::equal(inv->vteps[n], vtep, [](std::byte a, std::uint8_t b) {
                    return std::to_integer<std::uint8_t>(a) == b;
                })) {
                const auto& t = inv->tunnels[n];
                return (t.flags & p::tunnel_flag_certified) != 0 &&
                       (t.modes & p::tunnel_mode_bit(p::TunnelMode::wireguard)) != 0;
            }
        }
        return false;
    }

    template<class Inventory>
    auto store_tunnel_peers(const server_record& rec, const ipv6_address& vtep,
                            const std::set<ipv6_address>& others, const signing_key& key,
                            Inventory& inventory, const std::map<std::uint64_t, vtep_list>& vteps,
                            publish_report& out) const -> bool {
        namespace p = ak::proto;
        const auto wg = p::tunnel_mode_bit(p::TunnelMode::wireguard);
        // Which server each peer VTEP belongs to.
        std::map<ipv6_address, std::uint64_t> owner;
        for (const auto& [_, list] : vteps) {
            for (const auto& [s, a] : list) {
                owner.emplace(a, s);
            }
        }
        // Retired while it and every peer are certified; any one that stops
        // being certified brings the frame back.
        if (certified(inventory(rec._server_id), vtep) &&
            std::ranges::all_of(others, [&](const ipv6_address& o) {
                const auto it = owner.find(o);
                return it != owner.end() && certified(inventory(it->second), o);
            })) {
            ++out._retired;
            return true;
        }
        p::TunnelPeers frame;
        frame.server_id = rec._server_id;
        frame.key_id = key._key_id;
        std::ranges::copy(vtep, reinterpret_cast<std::uint8_t*>(frame.vtep.data()));
        for (const auto& other : others) {
            const auto& inv = inventory(owner.at(other));
            if (!inv) {
                continue;
            }
            for (std::size_t n = 0; n < inv->vteps.size() && n < inv->tunnels.size(); ++n) {
                const auto& t = inv->tunnels[n];
                if (!std::ranges::equal(inv->vteps[n], other,
                                        [](std::byte a, std::uint8_t b) {
                                            return std::to_integer<std::uint8_t>(a) == b;
                                        }) ||
                    (t.modes & wg) == 0 || std::ranges::all_of(t.public_key, [](std::byte b) {
                        return b == std::byte{0};
                    })) {
                    continue;
                }
                p::TunnelPeer peer;
                peer.vtep = inv->vteps[n];
                peer.mode = p::TunnelMode::wireguard;
                peer.key = t.public_key;
                frame.peers.push_back(peer);
            }
        }
        if (frame.peers.size() > p::max_tunnel_peers) {
            return false;
        }
        std::ranges::sort(frame.peers, {}, &p::TunnelPeer::vtep);
        const auto frame_key = tunnel_frame_key(vtep);
        std::uint64_t version = 1;
        if (const auto it = rec._frames.find(frame_key); it != rec._frames.end()) {
            frame.peers_version = it->second._version;
            const auto same = p::encode_tunnel_peers(frame);
            if (same && same->size() == it->second._payload.size() &&
                std::equal(same->begin(), same->end() - p::ed25519_signature_size,
                           it->second._payload.begin())) {
                return true;  // unchanged
            }
            version = it->second._version + 1;
        }
        frame.peers_version = version;
        auto bytes = p::encode_tunnel_peers(frame);
        if (!bytes) {
            return false;
        }
        return store(rec, frame_key, p::RecordType::tunnel_peers, version, std::move(*bytes), key,
                     out);
    }
};

}  // namespace kythira::ec2
