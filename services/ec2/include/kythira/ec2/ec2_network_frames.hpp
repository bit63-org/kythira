// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_network_frames.hpp
/// @brief The frames a VPC's member servers get: `VpcConfig` (version 3,
///        with the VPC's internet and egress-only gateways; NAT gateways
///        come with task 17a's edge group) and `MapUpdate` (version 4),
///        built from the network group's committed state
///        (`.kiro/specs/ec2-compatible-api/` task 10, design "VPCs, subnets
///        and route tables", Requirements 11.7, 11.9 and 11.10).
///
/// A frame is a full snapshot of one VPC for one server (the server ID is
/// inside the signed bytes), so it is built from the state at a version,
/// signed with `sign_frame` (`ec2_signer.hpp`) and committed to the
/// server's outbox with `store_frame`, which keeps only the newest version
/// per key. The keys sort the config before the map (`n/<vni>/config` <
/// `n/<vni>/map`), so within one delivery pass a server sees a new
/// subnet's configuration before the mapping that first places an
/// interface in it; across passes the workflow commits the config first
/// (antikythera fails closed in the other order, vpc-subnets-routing
/// Requirement 2.6).
///
/// What the state machine stores maps onto the frames as follows:
///
/// - IPv4 blocks: the primary first, then the secondaries in ascending
///   prefix order (the frame's rule; `DescribeVpcs` keeps association
///   order). The DNS server is the primary block's base + 2, EC2's
///   AmazonProvidedDNS.
/// - Subnets in ascending ID order, each with its table's number (the
///   main table's without an association).
/// - Tables in ascending number order with their routes in the frame's
///   order (family, prefix, length), which is the order the state machine
///   keeps.
/// - Interfaces: only attached ones, each with its MAC, its server's VTEP,
///   its subnet, its source/destination check and whether its security
///   groups are enforced (every interface the API made; task 17b); their
///   addresses sorted.
///
/// `SecurityPolicy` (task 17b, antikythera vpc-security-groups
/// Requirement 5) goes to every member server at the VPC's policy
/// version: the groups with an enforced interface on that server and
/// their rules (inbound then outbound, each sorted by its encoded bytes),
/// the memberships of every attached enforced interface of the VPC (so a
/// rule naming a group matches remote members), and the tracking settings
/// of the server's own enforced interfaces. Its key `n/<vni>/groups` sorts
/// after the config and before the map, so a server learns an
/// interface's groups before the mapping that marks it enforced (a NIC
/// enforced without its groups is denied everything). The network group
/// checks every server's bounds before the commit, so encoding never
/// fails on committed state. A VPC from before security groups (policy
/// version 0) has none.
///
/// A VPC without a subnet has no `VpcConfig` (the frame needs one), and
/// none is needed: a server only hosts the VPC through an interface,
/// which is in a subnet.
///
/// Built only under `KYTHIRA_EC2_FLEET`: the frames use antikythera's codecs.

#include <kythira/ec2/ec2_network_group.hpp>

#include "proto/map_update.hpp"
#include "proto/security_policy.hpp"
#include "proto/vpc_config.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace kythira::ec2 {

/// The DHCP settings every VPC's frame carries (one set per region until
/// DHCP option sets are supported).
struct network_frame_config {
    /// The MAC guests see for their gateway: locally administered unicast.
    std::uint64_t _gateway_mac = 0x02'4b'59'ff'ff'feULL;
    /// EC2's domain for the region: `ec2.internal` in us-east-1,
    /// `<region>.compute.internal` elsewhere.
    std::string _domain = "ec2.internal";
    std::uint32_t _lease_seconds = 3600;
};

/// EC2's default domain name for a region.
[[nodiscard]] inline auto default_domain(std::string_view region) -> std::string {
    return region == "us-east-1" ? std::string("ec2.internal")
                                 : std::string(region) + ".compute.internal";
}

/// The outbox key of a VPC's frame of one kind (`config` or `map`).
[[nodiscard]] inline auto network_frame_key(std::uint32_t vni, std::string_view kind)
    -> std::string {
    return "n/" + std::to_string(vni) + "/" + std::string(kind);
}

namespace network_frames_detail {

[[nodiscard]] inline auto v4(std::uint32_t a) -> ak::proto::Ipv4Address {
    return {static_cast<std::byte>(a >> 24U), static_cast<std::byte>(a >> 16U),
            static_cast<std::byte>(a >> 8U), static_cast<std::byte>(a)};
}

[[nodiscard]] inline auto v6(const ipv6_address& a) -> ak::proto::Ipv6Address {
    ak::proto::Ipv6Address out{};
    std::ranges::transform(a, out.begin(),
                           [](std::uint8_t b) { return static_cast<std::byte>(b); });
    return out;
}

[[nodiscard]] inline auto mac(std::uint64_t m) -> ak::proto::Mac {
    ak::proto::Mac out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out.at(i) = static_cast<std::byte>((m >> (8U * (out.size() - 1 - i))) & 0xFFU);
    }
    return out;
}

/// One rule as the frame carries it: ICMP's "any" is 0xFFFF, every
/// protocol without ports has zeros.
[[nodiscard]] inline auto security_rule(const security_group_rule& r) -> ak::proto::SecurityRule {
    namespace p = ak::proto;
    p::SecurityRule out;
    if (r._all_protocols) {
        out.flags = p::security_rule_all_protocols;
    } else {
        out.protocol = r._protocol;
        const bool ports = r._protocol == k_protocol_tcp || r._protocol == k_protocol_udp;
        const bool icmp = r._protocol == k_protocol_icmp || r._protocol == k_protocol_icmpv6;
        if (ports || icmp) {
            const auto field = [&](std::int32_t v) {
                return v < 0 ? p::security_icmp_any : static_cast<std::uint16_t>(v);
            };
            out.from = field(r._from);
            out.to = field(r._to);
        }
    }
    if (r._family == k_peer_group) {
        out.flags |= p::security_rule_peer_group;
        out.family = p::security_family_group;
        out.peer = p::security_group_peer(r._peer_group);
    } else {
        out.family = r._family;
        out.length = r._length;
        std::ranges::transform(r._prefix, out.peer.begin(),
                               [](std::uint8_t b) { return static_cast<std::byte>(b); });
    }
    return out;
}

[[nodiscard]] inline auto security_rules(const security_group_record& g, rule_direction d)
    -> std::vector<ak::proto::SecurityRule> {
    std::vector<ak::proto::SecurityRule> out;
    for (const auto& r : g._rules) {
        if (r._direction == d) {
            out.push_back(security_rule(r));
        }
    }
    const auto bytes = [](const ak::proto::SecurityRule& r) {
        return ak::proto::detail::security_rule_bytes(r);
    };
    std::ranges::sort(out, {}, bytes);
    const auto [first, last] = std::ranges::unique(out, {}, bytes);
    out.erase(first, last);
    return out;
}

/// A route's kind in the frame. A gateway route whose gateway is detached
/// or deleted (`blackhole`) goes as an interface route to the gateway's ID:
/// the frame must not name an unlisted gateway, and no interface holds
/// that ID (the two share one never-reused ID space), so the role drops
/// what matches it, as EC2 does, instead of falling through to a shorter
/// route as leaving it out would.
[[nodiscard]] inline auto route_kind(const network_state_machine& sm, const vpc_record& v,
                                     const route_record& r) -> ak::proto::RouteKind {
    namespace p = ak::proto;
    switch (r._target) {
        case route_target::local:
            return p::RouteKind::local;
        case route_target::network_interface:
            return p::RouteKind::nic;
        case route_target::internet_gateway:
            return sm.route_active(r, v) ? p::RouteKind::igw : p::RouteKind::nic;
        case route_target::egress_only_internet_gateway:
            return sm.route_active(r, v) ? p::RouteKind::eigw : p::RouteKind::nic;
        case route_target::nat_gateway:
            return sm.route_active(r, v) ? p::RouteKind::nat : p::RouteKind::nic;
    }
    return p::RouteKind::nic;
}

static_assert(k_max_vpc_nat_gateways == ak::proto::max_vpc_nat_gateways);

}  // namespace network_frames_detail

/// The VPC's `VpcConfig` for one server, unsigned (zero signature), or
/// nullopt when the VPC has no subnet yet.
[[nodiscard]] inline auto build_vpc_config(const network_state_machine& sm, const vpc_record& v,
                                           std::uint64_t server_id, std::uint16_t key_id,
                                           const network_frame_config& cfg)
    -> std::optional<ak::proto::VpcConfigFrame> {
    namespace d = network_frames_detail;
    namespace p = ak::proto;
    if (v._subnets.empty() || v._ipv4.empty()) {
        return std::nullopt;
    }
    p::VpcConfigFrame f;
    f.server_id = server_id;
    f.key_id = key_id;
    f.vni = v._vni;
    f.config_version = v._config_version;
    f.gateway_mac = d::mac(cfg._gateway_mac);
    f.domain = cfg._domain;
    f.lease_seconds = cfg._lease_seconds;
    f.ipv4_blocks.push_back(
        {.prefix = d::v4(v._ipv4.front()._cidr._prefix), .length = v._ipv4.front()._cidr._length});
    std::vector<ipv4_cidr> secondaries;
    for (std::size_t i = 1; i < v._ipv4.size(); ++i) {
        secondaries.push_back(v._ipv4.at(i)._cidr);
    }
    std::ranges::sort(secondaries, {}, &ipv4_cidr::_prefix);
    for (const auto& c : secondaries) {
        f.ipv4_blocks.push_back({.prefix = d::v4(c._prefix), .length = c._length});
    }
    if (v._ipv6) {
        f.ipv6_block = d::v6(v._ipv6->_prefix);
    }
    f.dns4.push_back(d::v4(v._ipv4.front()._cidr._prefix + 2));
    for (const auto sid : v._subnets) {
        const auto& s = sm.subnets().at(sid);
        const auto* t = sm.table_of(s);
        p::VpcSubnet out;
        out.subnet_id = s._id;
        out.table = t == nullptr ? 0 : t->_number;
        out.ipv4_prefix = d::v4(s._cidr._prefix);
        out.ipv4_length = s._cidr._length;
        if (s._ipv6) {
            out.ipv6_prefix = d::v6(s._ipv6->_prefix);
        }
        f.subnets.push_back(out);
    }
    for (const auto tid : v._tables) {
        const auto& t = sm.tables().at(tid);
        p::VpcRouteTable out;
        out.table = t._number;
        out.main = t._main;
        for (const auto& r : t._routes) {
            out.routes.push_back(
                {.kind = d::route_kind(sm, v, r),
                 .family = r._family == 4 ? p::RouteFamily::ipv4 : p::RouteFamily::ipv6,
                 .length = r._length,
                 .prefix = d::v6(r._prefix),
                 .target_nic = r._target == route_target::local ? 0 : r._interface_id});
        }
        f.tables.push_back(std::move(out));
    }
    std::ranges::sort(f.tables, {}, &p::VpcRouteTable::table);
    // Task 17a: the attached internet gateway and the egress-only gateway,
    // IDs ascending.
    if (v._internet_gateway_id != 0) {
        f.gateways.push_back({.gateway_id = v._internet_gateway_id, .kind = p::GatewayKind::igw});
    }
    if (v._egress_gateway_id != 0) {
        f.gateways.push_back({.gateway_id = v._egress_gateway_id, .kind = p::GatewayKind::eigw});
    }
    // Its NAT gateways, each with its subnet and its interface's private
    // addresses. This server's port blocks come with the edge group's
    // grants (a later part of 17a); until then the role holds none and
    // drops what the gateway would translate.
    for (const auto& [id, n] : sm.nat_gateways()) {
        if (n._vpc_id != v._id) {
            continue;
        }
        p::VpcGateway g{.gateway_id = id, .kind = p::GatewayKind::nat, .subnet_id = n._subnet_id};
        for (const auto a : sm.interfaces().at(n._interface_id)._ipv4) {
            g.addresses.push_back(d::v4(a));
        }
        f.gateways.push_back(std::move(g));
    }
    std::ranges::sort(f.gateways, {}, &p::VpcGateway::gateway_id);
    return f;
}

/// The VPC's `MapUpdate` for one server, unsigned (zero signature).
[[nodiscard]] inline auto build_map_update(const network_state_machine& sm, const vpc_record& v,
                                           std::uint64_t server_id, std::uint16_t key_id)
    -> ak::proto::MapUpdate {
    namespace d = network_frames_detail;
    namespace p = ak::proto;
    p::MapUpdate m;
    m.server_id = server_id;
    m.key_id = key_id;
    m.vni = v._vni;
    m.map_version = v._map_version;
    for (const auto id : v._interfaces) {
        const auto& i = sm.interfaces().at(id);
        if (!i._attachment) {
            continue;
        }
        m.entries.push_back({.nic_id = i._id,
                             .mac = d::mac(i._mac),
                             .owner_vtep = d::v6(i._attachment->_vtep),
                             .source_dest_check = i._source_dest_check,
                             .security_groups_enforced = i._enforced,
                             .subnet_id = i._subnet_id});
        for (const auto a : i._ipv4) {
            m.ipv4.push_back({.nic_id = i._id, .address = d::v4(a)});
        }
        for (const auto& a : i._ipv6) {
            m.ipv6.push_back({.nic_id = i._id, .address = d::v6(a)});
        }
    }
    std::ranges::sort(m.ipv4, std::ranges::lexicographical_compare, &p::GuestIpv4::address);
    std::ranges::sort(m.ipv6, std::ranges::lexicographical_compare, &p::GuestIpv6::address);
    return m;
}

/// The VPC's `SecurityPolicy` for one server, unsigned (zero signature),
/// or nullopt for a VPC from before security groups.
[[nodiscard]] inline auto build_security_policy(const network_state_machine& sm,
                                                const vpc_record& v, std::uint64_t server_id,
                                                std::uint16_t key_id)
    -> std::optional<ak::proto::SecurityPolicy> {
    namespace d = network_frames_detail;
    namespace p = ak::proto;
    if (v._policy_version == 0) {
        return std::nullopt;
    }
    p::SecurityPolicy f;
    f.server_id = server_id;
    f.key_id = key_id;
    f.vni = v._vni;
    f.policy_version = v._policy_version;
    std::set<std::uint64_t> local;
    for (const auto id : v._interfaces) {  // ascending: the frame's NIC order
        const auto& i = sm.interfaces().at(id);
        if (!i._attachment || !i._enforced) {
            continue;
        }
        if (!i._groups.empty()) {
            p::SecurityMember m{.nic_id = i._id, .groups = i._groups};
            std::ranges::sort(m.groups);
            m.groups.erase(std::ranges::unique(m.groups).begin(), m.groups.end());
            f.members.push_back(std::move(m));
        }
        if (i._attachment->_server_id != server_id) {
            continue;
        }
        local.insert(i._groups.begin(), i._groups.end());
        const auto t = i._tracking.value_or(connection_tracking{});
        f.tracking.push_back({.nic_id = i._id,
                              .tcp_established = t._tcp_established,
                              .udp_stream = t._udp_stream,
                              .udp = t._udp});
    }
    for (const auto g : local) {
        const auto* rec = sm.find_group(g);
        if (rec == nullptr) {
            continue;
        }
        f.groups.push_back({.group_id = g,
                            .inbound = d::security_rules(*rec, rule_direction::ingress),
                            .outbound = d::security_rules(*rec, rule_direction::egress)});
    }
    return f;
}

/// The encoded (unsigned) `SecurityPolicy`, or nullopt without one.
[[nodiscard]] inline auto encode_security_policy_for(const network_state_machine& sm,
                                                     const vpc_record& v, std::uint64_t server_id,
                                                     std::uint16_t key_id)
    -> std::optional<std::vector<std::byte>> {
    auto f = build_security_policy(sm, v, server_id, key_id);
    if (!f) {
        return std::nullopt;
    }
    auto bytes = ak::proto::encode_security_policy(*f);
    if (!bytes) {
        return std::nullopt;
    }
    return std::move(*bytes);
}

/// The encoded (unsigned) `VpcConfig`, or nullopt without one; never fails
/// on a state the network group committed.
[[nodiscard]] inline auto encode_vpc_config_for(const network_state_machine& sm,
                                                const vpc_record& v, std::uint64_t server_id,
                                                std::uint16_t key_id,
                                                const network_frame_config& cfg)
    -> std::optional<std::vector<std::byte>> {
    auto f = build_vpc_config(sm, v, server_id, key_id, cfg);
    if (!f) {
        return std::nullopt;
    }
    auto bytes = ak::proto::encode_vpc_config(*f);
    if (!bytes) {
        return std::nullopt;
    }
    return std::move(*bytes);
}

[[nodiscard]] inline auto encode_map_update_for(const network_state_machine& sm,
                                                const vpc_record& v, std::uint64_t server_id,
                                                std::uint16_t key_id)
    -> std::optional<std::vector<std::byte>> {
    auto bytes = ak::proto::encode_map_update(build_map_update(sm, v, server_id, key_id));
    if (!bytes) {
        return std::nullopt;
    }
    return std::move(*bytes);
}

}  // namespace kythira::ec2
