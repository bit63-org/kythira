// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_network_frames.hpp
/// @brief The frames a VPC's member servers get: `VpcConfig` (version 3,
///        without gateways until task 17a) and `MapUpdate` (version 4),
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
///   its subnet and its source/destination check; their addresses sorted.
///
/// A VPC without a subnet has no `VpcConfig` (the frame needs one), and
/// none is needed: a server only hosts the VPC through an interface,
/// which is in a subnet.
///
/// Built only under `KYTHIRA_EC2_FLEET`: the frames use antikythera's codecs.

#include <kythira/ec2/ec2_network_group.hpp>

#include "proto/map_update.hpp"
#include "proto/vpc_config.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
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
                {.kind = r._target == route_target::local ? p::RouteKind::local : p::RouteKind::nic,
                 .family = r._family == 4 ? p::RouteFamily::ipv4 : p::RouteFamily::ipv6,
                 .length = r._length,
                 .prefix = d::v6(r._prefix),
                 .target_nic = r._target == route_target::local ? 0 : r._interface_id});
        }
        f.tables.push_back(std::move(out));
    }
    std::ranges::sort(f.tables, {}, &p::VpcRouteTable::table);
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
                             .security_groups_enforced = false,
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
