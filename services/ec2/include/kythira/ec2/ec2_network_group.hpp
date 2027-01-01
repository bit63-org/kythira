// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_network_group.hpp
/// @brief The network group: VPCs, their CIDR blocks, subnets with their
///        address pools, route tables, routes and associations, and network
///        interfaces, as a replicated state machine
///        (`.kiro/specs/ec2-compatible-api/` task 10, design "VPCs, subnets
///        and route tables" and "Partitioning", Requirements 4.1 and
///        11.1-11.11).
///
/// ### What it holds
///
/// Everything antikythera's `VpcConfig` carries for a VPC (its blocks,
/// subnets, route tables with their routes, the subnets' associations and
/// the main table), every interface's subnet, MAC, addresses and
/// attachment (which `MapUpdate` carries), and the address allocators: one
/// bitmap per subnet IPv4 prefix (8 KiB for a /16) with the five reserved
/// addresses set from the start, and a growing counter per IPv6 /64.
/// Each VPC's security groups sit here too (task 17b,
/// `ec2_security_groups.hpp`): its `default` group, made in the commit that
/// makes the VPC, every other group with its rules, and each interface's
/// groups and tracking settings, under one policy version per VPC, so a
/// rule change and the mapping change it may need commit together.
/// Groups are keyed `n/<vni>`, so one group may hold many VPCs; nothing
/// here relates two VPCs.
///
/// ### Commands decide, callers allocate
///
/// IDs, VNIs and MACs come from the catalog (`ec2_catalog.hpp`) before the
/// command is proposed, so a create names everything it makes. A create
/// whose ID already exists is a retried proposal and changes nothing
/// (`_duplicate`); a client's retry is the ClientToken index's business,
/// one level up. Every other rule is checked here, against committed
/// state, so two front ends racing for the last subnet slot or the same
/// address cannot both win, and every error is EC2's code and message,
/// decided alike on every replica. Every command carries the caller's
/// account: another account's resource reads as not found, as on EC2.
///
/// ### Versions
///
/// Each VPC has a config version and a map version, both starting at 1
/// and never going back. Every committed change to what `VpcConfig` carries
/// (a block, subnet, table, route or association) bumps the config version
/// in the same commit; every change to what `MapUpdate` carries (an
/// interface attached or detached, its source/destination check) bumps the
/// map version. The frames themselves are built from this state
/// (`ec2_network_frames.hpp`), signed and committed to the outboxes of the
/// VPC's member servers, which are the servers its attached interfaces
/// are on. `map_applied` records each member's newest applied map version;
/// a VPC is converged when every member has applied the newest
/// (Requirement 11.11).
///
/// ### Bounds
///
/// The commands refuse anything that would make a frame antikythera's
/// encoder refuses (Requirement 11.7): five IPv4 blocks and one IPv6 /56,
/// 200 subnets, 200 tables, 1,000 interface routes per table and 4,096
/// routes across the tables (local routes included), 4,096 interfaces and
/// 8,192 addresses of each family per VPC. They are checked before the
/// commit, so the encoder never fails after one. The same holds for every
/// server's `SecurityPolicy` frame (Requirement 20.10: 1,024 groups, 4,096
/// rules, 4,096 members, 16,384 memberships, 1,024 tracking entries) and
/// for an interface's groups (1,000 rules a direction), checked on every
/// command that changes rules, memberships or attachments.
///
/// ### Error codes
///
/// Codes follow EC2's documented error list. Where the list leaves the
/// exact code for a case open (a block still used by a subnet, the main
/// association) the choice is noted at the site; task 19's recorded EC2
/// responses confirm or correct them.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_security_groups.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

// ---- limits (antikythera's VpcConfig and MapUpdate bounds) ---------------

inline constexpr std::size_t k_max_vpc_ipv4_blocks = 5;
inline constexpr std::size_t k_max_vpc_subnets = 200;
inline constexpr std::size_t k_max_vpc_route_tables = 200;
inline constexpr std::size_t k_max_vpc_routes = 4096;  ///< every table's, local included
inline constexpr std::size_t k_max_table_nic_routes = 1000;
inline constexpr std::size_t k_max_vpc_interfaces = 4096;
/// A VPC's MACs (ec2-controller-scale Requirement 4.4): the locally
/// administered prefix 02:4b:59 with a per-VPC 24-bit counter. The gateway
/// MAC every VPC's VpcConfig names, 02:4b:59:ff:ff:fe
/// (`network_frame_config`), and the all-ones value are never handed out.
inline constexpr std::uint64_t k_vpc_mac_prefix = 0x02'4b'59'00'00'00ULL;
/// The MAC of a BlueField-2 card's mailbox function, 02:41:4b:4d:42:01
/// (antikythera host-model-profiles design, task 3): hull finds its
/// mailbox by it, and the card refuses a guest NIC that has it, so no
/// interface may be given it, chosen or allocated.
inline constexpr std::uint64_t k_card_mailbox_mac = 0x02'41'4b'4d'42'01ULL;
inline constexpr std::uint32_t k_vpc_mac_last = 0xFF'FF'FDU;
[[nodiscard]] constexpr auto vpc_mac_low(std::uint64_t mac) -> std::uint32_t {
    return (mac & ~std::uint64_t{0xFF'FF'FF}) == k_vpc_mac_prefix
               ? static_cast<std::uint32_t>(mac & 0xFF'FF'FFU)
               : 0;
}
inline constexpr std::size_t k_max_vpc_addresses = 8192;  ///< per address family
/// Addresses of one family on one interface (EC2's largest instance types
/// allow 50 IPv4 addresses per interface).
inline constexpr std::size_t k_max_interface_addresses = 50;
inline constexpr std::uint8_t k_min_ipv4_length = 16;
inline constexpr std::uint8_t k_max_ipv4_length = 28;
inline constexpr std::uint8_t k_vpc_ipv6_length = 56;
inline constexpr std::uint8_t k_subnet_ipv6_length = 64;
/// The first IPv6 interface ID handed out in a /64: EC2 reserves the
/// first four, like IPv4's.
inline constexpr std::uint64_t k_first_ipv6_host = 4;

using ipv6_address = std::array<std::uint8_t, 16>;

/// An IPv4 prefix: the address in host order and its length.
struct ipv4_cidr {
    std::uint32_t _prefix = 0;
    std::uint8_t _length = 0;
    friend auto operator==(const ipv4_cidr&, const ipv4_cidr&) -> bool = default;
};

/// An IPv6 prefix.
struct ipv6_cidr {
    ipv6_address _prefix{};
    std::uint8_t _length = 0;
    friend auto operator==(const ipv6_cidr&, const ipv6_cidr&) -> bool = default;
};

namespace network_detail {

[[nodiscard]] constexpr auto mask4(std::uint8_t length) -> std::uint32_t {
    return length == 0 ? 0U : ~std::uint32_t{0} << (32U - length);
}

[[nodiscard]] constexpr auto host_bits_clear(const ipv4_cidr& c) -> bool {
    return (c._prefix & ~mask4(c._length)) == 0;
}

[[nodiscard]] constexpr auto inside4(std::uint32_t a, const ipv4_cidr& c) -> bool {
    return (a & mask4(c._length)) == c._prefix;
}

[[nodiscard]] constexpr auto inside4(const ipv4_cidr& inner, const ipv4_cidr& outer) -> bool {
    return inner._length >= outer._length && inside4(inner._prefix, outer);
}

[[nodiscard]] constexpr auto overlap4(const ipv4_cidr& a, const ipv4_cidr& b) -> bool {
    return inside4(a, b) || inside4(b, a);
}

[[nodiscard]] inline auto prefix_match6(const ipv6_address& a, const ipv6_address& b,
                                        std::uint8_t length) -> bool {
    std::size_t bits = length;
    for (std::size_t i = 0; i < a.size() && bits > 0; ++i) {
        const auto take = std::min<std::size_t>(bits, 8);
        const auto m = static_cast<std::uint8_t>(0xFFU << (8U - take));
        if ((a.at(i) & m) != (b.at(i) & m)) {
            return false;
        }
        bits -= take;
    }
    return true;
}

[[nodiscard]] inline auto host_bits_clear(const ipv6_cidr& c) -> bool {
    ipv6_address zero{};
    for (std::size_t i = 0; i < 16; ++i) {
        const auto bit = i * 8;
        if (bit + 8 <= c._length) {
            zero.at(i) = c._prefix.at(i);
        } else if (bit < c._length) {
            const auto m = static_cast<std::uint8_t>(0xFFU << (8U - (c._length - bit)));
            zero.at(i) = static_cast<std::uint8_t>(c._prefix.at(i) & m);
        }
    }
    return zero == c._prefix;
}

[[nodiscard]] inline auto inside6(const ipv6_cidr& inner, const ipv6_cidr& outer) -> bool {
    return inner._length >= outer._length &&
           prefix_match6(inner._prefix, outer._prefix, outer._length);
}

/// The low 64 bits (the interface ID inside a /64).
[[nodiscard]] inline auto low64(const ipv6_address& a) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 8; i < 16; ++i) {
        v = (v << 8U) | a.at(i);
    }
    return v;
}

[[nodiscard]] inline auto with_low64(ipv6_address a, std::uint64_t v) -> ipv6_address {
    for (std::size_t i = 15; i >= 8; --i) {
        a.at(i) = static_cast<std::uint8_t>(v & 0xFFU);
        v >>= 8U;
    }
    return a;
}

[[nodiscard]] inline auto err(std::string_view code, std::string message) -> aws_ec2::error {
    return aws_ec2::make_error(code, std::move(message));
}

}  // namespace network_detail

// ---- records ---------------------------------------------------------------

/// One of a VPC's IPv4 blocks, with its association ID.
struct vpc_ipv4_block {
    std::uint64_t _association_id = 0;
    ipv4_cidr _cidr{};
    friend auto operator==(const vpc_ipv4_block&, const vpc_ipv4_block&) -> bool = default;
};

/// A VPC's or a subnet's IPv6 block (a /56 or a /64).
struct ipv6_block {
    std::uint64_t _association_id = 0;
    ipv6_address _prefix{};
    friend auto operator==(const ipv6_block&, const ipv6_block&) -> bool = default;
};

/// Where a route sends traffic. Values are stored: never renumber.
enum class route_target : std::uint8_t {
    local,
    network_interface,
    internet_gateway,              ///< the VPC's attached `igw-` (task 17a)
    egress_only_internet_gateway,  ///< the VPC's `eigw-`, IPv6 only (task 17a)
    nat_gateway,                   ///< a `nat-` of the VPC, IPv4 only (task 17a)
};
inline constexpr std::uint8_t k_max_route_target =
    static_cast<std::uint8_t>(route_target::nat_gateway);

/// How a route was made, as `DescribeRouteTables` shows it (`Origin`).
enum class route_origin : std::uint8_t {
    create_route_table,
    create_route,
};
inline constexpr std::uint8_t k_max_route_origin =
    static_cast<std::uint8_t>(route_origin::create_route);

struct route_record {
    std::uint8_t _family = 4;  ///< 4 or 6
    ipv6_address _prefix{};    ///< IPv4 in the first four bytes, the rest zero
    std::uint8_t _length = 0;
    route_target _target = route_target::local;
    /// The target interface, or the target gateway for a gateway route (the
    /// two share the catalog's never-reused ID space); 0 for local.
    std::uint64_t _interface_id = 0;
    std::uint64_t _instance_id = 0;  ///< when made with InstanceId, for display
    route_origin _origin = route_origin::create_route_table;
    friend auto operator==(const route_record&, const route_record&) -> bool = default;
};

/// Routes are ordered as antikythera orders them: family, prefix, length.
[[nodiscard]] inline auto route_key_less(const route_record& a, const route_record& b) -> bool {
    if (a._family != b._family) {
        return a._family < b._family;
    }
    if (a._prefix != b._prefix) {
        return a._prefix < b._prefix;
    }
    return a._length < b._length;
}

[[nodiscard]] inline auto same_destination(const route_record& a, const route_record& b) -> bool {
    return a._family == b._family && a._prefix == b._prefix && a._length == b._length;
}

struct route_table_record {
    std::uint64_t _id = 0;
    std::uint64_t _vpc_id = 0;
    std::string _account{};
    std::uint16_t _number = 0;  ///< the frame's table number, the lowest free one
    bool _main = false;
    std::vector<route_record> _routes{};  ///< in route_key_less order
    tag_map _tags{};
    friend auto operator==(const route_table_record&, const route_table_record&) -> bool = default;
};

/// A subnet's explicit association with a table (the main association is
/// the VPC's `_main_association_id`).
struct route_table_association {
    std::uint64_t _id = 0;
    std::uint64_t _table_id = 0;
    std::uint64_t _subnet_id = 0;
    friend auto operator==(const route_table_association&, const route_table_association&)
        -> bool = default;
};

struct subnet_record {
    std::uint64_t _id = 0;
    std::uint64_t _vpc_id = 0;
    std::string _account{};
    std::string _zone{};
    ipv4_cidr _cidr{};
    std::optional<ipv6_block> _ipv6{};  ///< a /64
    bool _assign_ipv6_on_creation = false;
    bool _default_for_az = false;
    tag_map _tags{};
    /// One bit per address of the prefix, the reserved five set.
    std::vector<std::uint64_t> _used4{};
    std::uint32_t _free4 = 0;
    /// IPv6 interface IDs in use, and the next one the counter hands out.
    std::set<std::uint64_t> _used6{};
    std::uint64_t _next6 = k_first_ipv6_host;
    friend auto operator==(const subnet_record&, const subnet_record&) -> bool = default;

    [[nodiscard]] auto size4() const -> std::uint32_t {
        return std::uint32_t{1} << (32U - _cidr._length);
    }
    [[nodiscard]] auto used4(std::uint32_t offset) const -> bool {
        return ((_used4.at(offset / 64) >> (offset % 64)) & 1U) != 0;
    }
    auto set4(std::uint32_t offset, bool on) -> void {
        auto& w = _used4.at(offset / 64);
        const auto bit = std::uint64_t{1} << (offset % 64);
        if (on) {
            w |= bit;
        } else {
            w &= ~bit;
        }
    }
    /// Base, base + 1 (gateway), + 2 (DNS), + 3, and the last.
    [[nodiscard]] auto reserved4(std::uint32_t offset) const -> bool {
        return offset <= 3 || offset == size4() - 1;
    }
};

/// Where an interface is attached.
struct interface_attachment {
    std::uint64_t _attachment_id = 0;
    std::uint64_t _instance_id = 0;
    std::uint64_t _server_id = 0;
    ipv6_address _vtep{};  ///< the server's VTEP (IPv6 underlay address)
    std::uint32_t _device_index = 0;
    bool _delete_on_termination = false;
    std::int64_t _attached_ms = 0;
    friend auto operator==(const interface_attachment&, const interface_attachment&)
        -> bool = default;
};

struct interface_record {
    std::uint64_t _id = 0;
    std::uint64_t _vpc_id = 0;
    std::uint64_t _subnet_id = 0;
    std::string _account{};
    std::uint64_t _mac = 0;  ///< 48 bits
    std::string _description{};
    bool _source_dest_check = true;
    std::vector<std::uint32_t> _ipv4{};  ///< the primary first
    std::vector<ipv6_address> _ipv6{};
    std::optional<interface_attachment> _attachment{};
    tag_map _tags{};
    /// Its security groups, ascending (task 17b). An interface made before
    /// groups existed has none and is not enforced.
    std::vector<std::uint64_t> _groups{};
    /// Its `ConnectionTrackingSpecification`; nullopt is EC2's defaults.
    std::optional<connection_tracking> _tracking{};
    /// Whether its `MapUpdate` entry carries the security-groups flag: every
    /// interface the API makes (Requirement 20.7).
    bool _enforced = false;
    friend auto operator==(const interface_record&, const interface_record&) -> bool = default;
};

struct vpc_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::uint32_t _vni = 0;
    bool _default = false;
    std::vector<vpc_ipv4_block> _ipv4{};  ///< the primary first, then in association order
    std::optional<ipv6_block> _ipv6{};    ///< a /56
    std::uint64_t _main_table_id = 0;
    std::uint64_t _main_association_id = 0;
    tag_map _tags{};
    std::uint64_t _config_version = 0;
    std::uint64_t _map_version = 0;
    std::set<std::uint64_t> _subnets{};
    std::set<std::uint64_t> _tables{};
    std::set<std::uint64_t> _interfaces{};
    /// Each member server's newest applied map version.
    std::map<std::uint64_t, std::uint64_t> _applied{};
    /// The VNI's reuse count (ec2-controller-scale Requirement 4.3).
    std::uint32_t _incarnation = 1;
    /// MACs are the VPC's own (ec2-controller-scale Requirement 4.4): a
    /// counter over the low 24 bits, then the free list, oldest first.
    std::uint32_t _next_mac = 1;
    std::deque<std::uint64_t> _free_macs{};
    /// Every server that ever applied one of the VPC's maps, kept when it
    /// leaves: it may still hold the VNI, so DeleteVpc names each to the
    /// catalog's quarantine (ec2-controller-scale Requirement 4.3).
    std::set<std::uint64_t> _holders{};
    /// Derived: the MACs the VPC's interfaces hold.
    std::set<std::uint64_t> _macs{};
    /// The version of everything its `SecurityPolicy` frames carry (groups,
    /// rules, memberships, tracking), bumped with any change to them
    /// (Requirement 20.8). 0 for a VPC made before security groups.
    std::uint64_t _policy_version = 0;
    /// Its `default` group (0 for a VPC made before security groups).
    std::uint64_t _default_group_id = 0;
    /// Derived: its groups.
    std::set<std::uint64_t> _groups{};
    /// Task 17a: the attached internet gateway (0: none). The gateway's own
    /// record is regional (the edge group); only the attachment is here.
    std::uint64_t _internet_gateway_id = 0;
    /// Derived: its egress-only internet gateway (0: none).
    std::uint64_t _egress_gateway_id = 0;
    friend auto operator==(const vpc_record&, const vpc_record&) -> bool = default;
};

/// An egress-only internet gateway: made in one VPC and never moved, so it
/// lives in that VPC's network group (task 17a, Requirement 19.3).
struct egress_gateway_record {
    std::uint64_t _id = 0;  ///< eigw-
    std::uint64_t _vpc_id = 0;
    std::string _account{};
    tag_map _tags{};
    friend auto operator==(const egress_gateway_record&, const egress_gateway_record&)
        -> bool = default;
};

/// antikythera's `max_vpc_nat_gateways`: the NAT gateways one `VpcConfig`
/// lists (the frames test checks the two agree).
inline constexpr std::size_t k_max_vpc_nat_gateways = 16;

/// A NAT gateway as its VPC sees it (task 17a): the requester-managed
/// interface in its subnet that holds its private address, which routes
/// and `VpcConfig` name. Its state, Elastic IP and tags are regional (the
/// edge group).
struct nat_gateway_entry {
    std::uint64_t _id = 0;  ///< nat-
    std::uint64_t _vpc_id = 0;
    std::uint64_t _subnet_id = 0;
    std::uint64_t _interface_id = 0;
    std::string _account{};
    friend auto operator==(const nat_gateway_entry&, const nat_gateway_entry&) -> bool = default;
};

// ---- commands ---------------------------------------------------------------

struct create_vpc_command {
    std::string _account{};
    std::uint64_t _vpc_id = 0;
    std::uint32_t _vni = 0;
    std::uint64_t _block_association_id = 0;
    ipv4_cidr _cidr{};
    std::optional<ipv6_block> _ipv6{};
    std::uint64_t _main_table_id = 0;
    std::uint64_t _main_association_id = 0;
    bool _default = false;
    tag_map _tags{};
    /// The VNI's incarnation from the catalog (ec2-controller-scale task 6).
    std::uint32_t _incarnation = 1;
    /// The VPC's `default` security group and its rules' IDs: inbound from
    /// itself, outbound to 0.0.0.0/0, and outbound to ::/0 with an IPv6
    /// block (Requirement 20.2). 0: no default group (a command from before
    /// security groups).
    std::uint64_t _default_group_id = 0;
    std::vector<std::uint64_t> _default_rule_ids{};
};
struct delete_vpc_command {
    std::string _account{};
    std::uint64_t _vpc_id = 0;
};
/// An IPv4 block, or with `_ipv6` the VPC's /56.
struct associate_vpc_cidr_command {
    std::string _account{};
    std::uint64_t _vpc_id = 0;
    std::uint64_t _association_id = 0;
    ipv4_cidr _cidr{};
    std::optional<ipv6_address> _ipv6{};
};
struct disassociate_vpc_cidr_command {
    std::string _account{};
    std::uint64_t _association_id = 0;
};
struct create_subnet_command {
    std::string _account{};
    std::uint64_t _subnet_id = 0;
    std::uint64_t _vpc_id = 0;
    std::string _zone{};
    ipv4_cidr _cidr{};
    std::optional<ipv6_block> _ipv6{};
    bool _default_for_az = false;
    tag_map _tags{};
};
struct delete_subnet_command {
    std::string _account{};
    std::uint64_t _subnet_id = 0;
};
struct modify_subnet_command {
    std::string _account{};
    std::uint64_t _subnet_id = 0;
    bool _assign_ipv6_on_creation = false;
};
struct associate_subnet_cidr_command {
    std::string _account{};
    std::uint64_t _subnet_id = 0;
    std::uint64_t _association_id = 0;
    ipv6_address _prefix{};
};
struct disassociate_subnet_cidr_command {
    std::string _account{};
    std::uint64_t _association_id = 0;
};
struct create_route_table_command {
    std::string _account{};
    std::uint64_t _table_id = 0;
    std::uint64_t _vpc_id = 0;
    tag_map _tags{};
};
struct delete_route_table_command {
    std::string _account{};
    std::uint64_t _table_id = 0;
};
struct associate_route_table_command {
    std::string _account{};
    std::uint64_t _association_id = 0;
    std::uint64_t _table_id = 0;
    std::uint64_t _subnet_id = 0;
};
struct disassociate_route_table_command {
    std::string _account{};
    std::uint64_t _association_id = 0;
};
/// Moves a subnet's association, or the main one, to another table under
/// a new association ID.
struct replace_route_table_association_command {
    std::string _account{};
    std::uint64_t _association_id = 0;
    std::uint64_t _new_association_id = 0;
    std::uint64_t _table_id = 0;
};
/// CreateRoute or ReplaceRoute (`_replace`): a destination and an interface,
/// or an instance with one interface in the VPC.
struct put_route_command {
    std::string _account{};
    std::uint64_t _table_id = 0;
    std::uint8_t _family = 4;
    ipv6_address _prefix{};
    std::uint8_t _length = 0;
    std::uint64_t _interface_id = 0;
    std::uint64_t _instance_id = 0;
    bool _replace = false;
    /// Task 17a: a gateway target instead of an interface
    /// (`internet_gateway` or `egress_only_internet_gateway`, with its ID
    /// in `_gateway_id`); `network_interface` for an interface route. A
    /// command from before gateways decodes as an interface route.
    route_target _gateway_kind = route_target::network_interface;
    std::uint64_t _gateway_id = 0;
};
struct delete_route_command {
    std::string _account{};
    std::uint64_t _table_id = 0;
    std::uint8_t _family = 4;
    ipv6_address _prefix{};
    std::uint8_t _length = 0;
};
struct create_interface_command {
    std::string _account{};
    std::uint64_t _interface_id = 0;
    std::uint64_t _subnet_id = 0;
    /// 0: the VPC allocates one (ec2-controller-scale Requirement 4.4);
    /// otherwise this one, which must be free in the VPC.
    std::uint64_t _mac = 0;
    std::string _description{};
    /// Asked-for IPv4 addresses (the primary first; without any, the
    /// primary comes from the pool), then `_ipv4_count` secondaries from the
    /// pool (`SecondaryPrivateIpAddressCount`).
    std::vector<std::uint32_t> _ipv4{};
    std::uint32_t _ipv4_count = 0;
    std::vector<ipv6_address> _ipv6{};
    std::uint32_t _ipv6_count = 0;
    /// Without asked-for IPv6 addresses: one when the subnet assigns IPv6
    /// on creation.
    bool _ipv6_subnet_default = true;
    tag_map _tags{};
    /// Task 17b: its groups (none: the VPC's default group), its tracking
    /// settings, and the account's quotas. A command from before security
    /// groups decodes with `_enforced` false and joins no group.
    std::vector<std::uint64_t> _groups{};
    std::optional<connection_tracking> _tracking{};
    bool _enforced = true;
    security_group_limits _limits{};
};
struct delete_interface_command {
    std::string _account{};
    std::uint64_t _interface_id = 0;
};
struct attach_interface_command {
    std::string _account{};
    std::uint64_t _interface_id = 0;
    interface_attachment _attachment{};
};
struct detach_interface_command {
    std::string _account{};
    std::uint64_t _attachment_id = 0;
};
struct modify_interface_command {
    std::string _account{};
    std::uint64_t _interface_id = 0;
    std::optional<bool> _source_dest_check{};
    std::optional<std::string> _description{};
};
/// CreateTags (`_tags`) or DeleteTags (`_delete`) on one resource of the group.
struct tag_resource_command {
    std::string _account{};
    std::string _resource{};  ///< the resource's EC2 ID, its prefix telling the kind
    std::vector<aws_ec2::tag> _tags{};
    bool _delete = false;
};
/// A member server's `map_applied` report.
struct map_applied_command {
    std::uint64_t _vpc_id = 0;
    std::uint64_t _server_id = 0;
    std::uint64_t _version = 0;
};
/// CreateSecurityGroup: the group and the ID of its allow-all egress rule.
struct create_security_group_command {
    std::string _account{};
    std::uint64_t _group_id = 0;
    std::uint64_t _vpc_id = 0;
    std::string _name{};
    std::string _description{};
    std::uint64_t _egress_rule_id = 0;
    tag_map _tags{};
};
struct delete_security_group_command {
    std::string _account{};
    std::uint64_t _group_id = 0;
};
/// AuthorizeSecurityGroupIngress / Egress: rules, normalised, each with
/// its new ID and direction; all or none are added.
struct authorize_rules_command {
    std::string _account{};
    std::uint64_t _group_id = 0;
    std::vector<security_group_rule> _rules{};
    security_group_limits _limits{};
};
/// RevokeSecurityGroupIngress / Egress: rules named by content (`_rules`,
/// IDs ignored) or by ID (`_rule_ids`), all in `_direction`; all or none
/// are removed.
struct revoke_rules_command {
    std::string _account{};
    std::uint64_t _group_id = 0;
    rule_direction _direction = rule_direction::ingress;
    std::vector<security_group_rule> _rules{};
    std::vector<std::uint64_t> _rule_ids{};
};
/// ModifySecurityGroupRules: each rule's new content under its ID (its
/// direction is kept).
struct modify_rules_command {
    std::string _account{};
    std::uint64_t _group_id = 0;
    std::vector<security_group_rule> _rules{};
};
/// UpdateSecurityGroupRuleDescriptionsIngress / Egress: each rule named by
/// ID (non-zero `_id`) or by content, with its new description.
struct rule_descriptions_command {
    std::string _account{};
    std::uint64_t _group_id = 0;
    rule_direction _direction = rule_direction::ingress;
    std::vector<security_group_rule> _rules{};
};
/// ModifyNetworkInterfaceAttribute's `Groups` and
/// `ConnectionTrackingSpecification`.
struct set_interface_groups_command {
    std::string _account{};
    std::uint64_t _interface_id = 0;
    std::optional<std::vector<std::uint64_t>> _groups{};
    std::optional<connection_tracking> _tracking{};
    security_group_limits _limits{};
};

/// AttachInternetGateway: the regional record already names the VPC (the
/// edge group commits first); this puts the gateway in the VPC's frames.
struct attach_internet_gateway_command {
    std::string _account{};
    std::uint64_t _vpc_id = 0;
    std::uint64_t _gateway_id = 0;
};
/// DetachInternetGateway: routes to it stay and read `blackhole`.
struct detach_internet_gateway_command {
    std::string _account{};
    std::uint64_t _vpc_id = 0;
    std::uint64_t _gateway_id = 0;
};
struct create_egress_gateway_command {
    std::string _account{};
    std::uint64_t _vpc_id = 0;
    std::uint64_t _gateway_id = 0;
    tag_map _tags{};
};
/// DeleteEgressOnlyInternetGateway: routes to it stay and read `blackhole`.
struct delete_egress_gateway_command {
    std::string _account{};
    std::uint64_t _gateway_id = 0;
};

/// CreateNatGateway's VPC half: the gateway's interface (made as
/// CreateNetworkInterface would, but owned by the gateway) and its entry.
struct create_nat_gateway_command {
    std::string _account{};
    std::uint64_t _nat_id = 0;
    create_interface_command _interface{};
};
/// DeleteNatGateway's VPC half: the interface goes, routes to the gateway
/// stay and read `blackhole`.
struct delete_nat_gateway_command {
    std::string _account{};
    std::uint64_t _nat_id = 0;
};

using network_command = std::variant<
    create_vpc_command, delete_vpc_command, associate_vpc_cidr_command,
    disassociate_vpc_cidr_command, create_subnet_command, delete_subnet_command,
    modify_subnet_command, associate_subnet_cidr_command, disassociate_subnet_cidr_command,
    create_route_table_command, delete_route_table_command, associate_route_table_command,
    disassociate_route_table_command, replace_route_table_association_command, put_route_command,
    delete_route_command, create_interface_command, delete_interface_command,
    attach_interface_command, detach_interface_command, modify_interface_command,
    tag_resource_command, map_applied_command, create_security_group_command,
    delete_security_group_command, authorize_rules_command, revoke_rules_command,
    modify_rules_command, rule_descriptions_command, set_interface_groups_command,
    attach_internet_gateway_command, detach_internet_gateway_command, create_egress_gateway_command,
    delete_egress_gateway_command, create_nat_gateway_command, delete_nat_gateway_command>;

/// What a command did. An empty `_code` is success.
struct network_result {
    std::string _code{};
    std::string _message{};
    /// A create whose ID already existed: a retried proposal, nothing changed.
    bool _duplicate = false;
    std::uint64_t _vpc_id = 0;
    std::uint32_t _vni = 0;
    std::uint64_t _config_version = 0;
    std::uint64_t _map_version = 0;
    /// The servers whose frames changed: every member of the VPC after the
    /// change, plus a server a detach removed.
    std::vector<std::uint64_t> _servers{};
    /// create_interface: the addresses given out.
    std::vector<std::uint32_t> _ipv4{};
    std::vector<ipv6_address> _ipv6{};
    /// create_route by InstanceId: the interface it resolved to.
    std::uint64_t _interface_id = 0;
    /// create_interface: its MAC. create_vpc, delete_vpc: the VNI's
    /// incarnation.
    std::uint64_t _mac = 0;
    std::uint32_t _incarnation = 0;
    /// The VPC's security policy version after the command (task 17b).
    std::uint64_t _policy_version = 0;
    friend auto operator==(const network_result&, const network_result&) -> bool = default;

    [[nodiscard]] auto ok() const -> bool { return _code.empty(); }
    [[nodiscard]] auto error() const -> aws_ec2::error {
        return aws_ec2::make_error(_code, _message);
    }
};

// ---- codec -------------------------------------------------------------------

namespace network_codec {

inline auto put(codec::writer& w, const ipv6_address& a) -> void {
    for (const auto b : a) {
        w.u8(b);
    }
}
inline auto get6(codec::reader& r) -> ipv6_address {
    ipv6_address a{};
    for (auto& b : a) {
        b = r.u8();
    }
    return a;
}
inline auto put(codec::writer& w, const ipv4_cidr& c) -> void {
    w.u32(c._prefix).u8(c._length);
}
inline auto get4(codec::reader& r) -> ipv4_cidr {
    ipv4_cidr c;
    c._prefix = r.u32();
    c._length = r.u8();
    return c;
}
inline auto put(codec::writer& w, const std::optional<ipv6_block>& b) -> void {
    w.boolean(b.has_value());
    if (b) {
        w.u64(b->_association_id);
        put(w, b->_prefix);
    }
}
inline auto get_block6(codec::reader& r) -> std::optional<ipv6_block> {
    if (!r.boolean()) {
        return std::nullopt;
    }
    ipv6_block b;
    b._association_id = r.u64();
    b._prefix = get6(r);
    return b;
}
inline auto put(codec::writer& w, const tag_map& t) -> void {
    w.u32(static_cast<std::uint32_t>(t.size()));
    for (const auto& [k, v] : t) {
        w.str(k).str(v);
    }
}
inline auto get_tags(codec::reader& r) -> tag_map {
    tag_map t;
    const auto n = r.count(8);
    for (std::uint32_t i = 0; i < n; ++i) {
        auto k = r.str();
        t.insert_or_assign(std::move(k), r.str());
    }
    return t;
}
inline auto put(codec::writer& w, const interface_attachment& a) -> void {
    w.u64(a._attachment_id).u64(a._instance_id).u64(a._server_id);
    put(w, a._vtep);
    w.u32(a._device_index).boolean(a._delete_on_termination).i64(a._attached_ms);
}
inline auto get_attachment(codec::reader& r) -> interface_attachment {
    interface_attachment a;
    a._attachment_id = r.u64();
    a._instance_id = r.u64();
    a._server_id = r.u64();
    a._vtep = get6(r);
    a._device_index = r.u32();
    a._delete_on_termination = r.boolean();
    a._attached_ms = r.i64();
    return a;
}
template<class T, class F> auto put_list(codec::writer& w, const std::vector<T>& v, F f) -> void {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& x : v) {
        f(x);
    }
}
template<class T, class F>
auto get_list(codec::reader& r, std::size_t min_bytes, F f) -> std::vector<T> {
    std::vector<T> v;
    const auto n = r.count(min_bytes);
    for (std::uint32_t i = 0; i < n; ++i) {
        v.push_back(f());
    }
    return v;
}

}  // namespace network_codec

inline constexpr std::uint8_t k_network_command_version = 1;

[[nodiscard]] inline auto encode_command(const network_command& c) -> std::vector<std::byte> {
    using namespace network_codec;
    codec::writer w;
    w.u8(k_network_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, create_vpc_command>) {
                w.str(v._account).u64(v._vpc_id).u32(v._vni).u64(v._block_association_id);
                put(w, v._cidr);
                put(w, v._ipv6);
                w.u64(v._main_table_id).u64(v._main_association_id).boolean(v._default);
                put(w, v._tags);
                // Last, so a command committed before the incarnation
                // existed still decodes (as incarnation 1).
                w.u32(v._incarnation);
                // Then the default group (task 17b), absent before it.
                w.u64(v._default_group_id);
                security_codec::put_ids(w, v._default_rule_ids);
            } else if constexpr (std::is_same_v<T, delete_vpc_command>) {
                w.str(v._account).u64(v._vpc_id);
            } else if constexpr (std::is_same_v<T, associate_vpc_cidr_command>) {
                w.str(v._account).u64(v._vpc_id).u64(v._association_id);
                put(w, v._cidr);
                w.boolean(v._ipv6.has_value());
                if (v._ipv6) {
                    put(w, *v._ipv6);
                }
            } else if constexpr (std::is_same_v<T, disassociate_vpc_cidr_command> ||
                                 std::is_same_v<T, disassociate_subnet_cidr_command> ||
                                 std::is_same_v<T, disassociate_route_table_command>) {
                w.str(v._account).u64(v._association_id);
            } else if constexpr (std::is_same_v<T, create_subnet_command>) {
                w.str(v._account).u64(v._subnet_id).u64(v._vpc_id).str(v._zone);
                put(w, v._cidr);
                put(w, v._ipv6);
                w.boolean(v._default_for_az);
                put(w, v._tags);
            } else if constexpr (std::is_same_v<T, delete_subnet_command>) {
                w.str(v._account).u64(v._subnet_id);
            } else if constexpr (std::is_same_v<T, modify_subnet_command>) {
                w.str(v._account).u64(v._subnet_id).boolean(v._assign_ipv6_on_creation);
            } else if constexpr (std::is_same_v<T, associate_subnet_cidr_command>) {
                w.str(v._account).u64(v._subnet_id).u64(v._association_id);
                put(w, v._prefix);
            } else if constexpr (std::is_same_v<T, create_route_table_command>) {
                w.str(v._account).u64(v._table_id).u64(v._vpc_id);
                put(w, v._tags);
            } else if constexpr (std::is_same_v<T, delete_route_table_command>) {
                w.str(v._account).u64(v._table_id);
            } else if constexpr (std::is_same_v<T, associate_route_table_command>) {
                w.str(v._account).u64(v._association_id).u64(v._table_id).u64(v._subnet_id);
            } else if constexpr (std::is_same_v<T, replace_route_table_association_command>) {
                w.str(v._account).u64(v._association_id).u64(v._new_association_id);
                w.u64(v._table_id);
            } else if constexpr (std::is_same_v<T, put_route_command>) {
                w.str(v._account).u64(v._table_id).u8(v._family);
                put(w, v._prefix);
                w.u8(v._length).u64(v._interface_id).u64(v._instance_id).boolean(v._replace);
                w.u8(static_cast<std::uint8_t>(v._gateway_kind)).u64(v._gateway_id);
            } else if constexpr (std::is_same_v<T, delete_route_command>) {
                w.str(v._account).u64(v._table_id).u8(v._family);
                put(w, v._prefix);
                w.u8(v._length);
            } else if constexpr (std::is_same_v<T, create_interface_command>) {
                w.str(v._account).u64(v._interface_id).u64(v._subnet_id).u64(v._mac);
                w.str(v._description);
                put_list(w, v._ipv4, [&w](std::uint32_t a) { w.u32(a); });
                w.u32(v._ipv4_count);
                put_list(w, v._ipv6, [&w](const ipv6_address& a) { put(w, a); });
                w.u32(v._ipv6_count).boolean(v._ipv6_subnet_default);
                put(w, v._tags);
                // Task 17b's fields last, absent before it.
                security_codec::put_ids(w, v._groups);
                security_codec::put(w, v._tracking);
                w.boolean(v._enforced);
                security_codec::put(w, v._limits);
            } else if constexpr (std::is_same_v<T, delete_interface_command>) {
                w.str(v._account).u64(v._interface_id);
            } else if constexpr (std::is_same_v<T, attach_interface_command>) {
                w.str(v._account).u64(v._interface_id);
                put(w, v._attachment);
            } else if constexpr (std::is_same_v<T, detach_interface_command>) {
                w.str(v._account).u64(v._attachment_id);
            } else if constexpr (std::is_same_v<T, modify_interface_command>) {
                w.str(v._account).u64(v._interface_id);
                w.boolean(v._source_dest_check.has_value());
                if (v._source_dest_check) {
                    w.boolean(*v._source_dest_check);
                }
                w.boolean(v._description.has_value());
                if (v._description) {
                    w.str(*v._description);
                }
            } else if constexpr (std::is_same_v<T, tag_resource_command>) {
                w.str(v._account).str(v._resource).boolean(v._delete);
                put_list(w, v._tags, [&w](const aws_ec2::tag& t) {
                    w.str(t.key).boolean(t.value.has_value());
                    if (t.value) {
                        w.str(*t.value);
                    }
                });
            } else if constexpr (std::is_same_v<T, map_applied_command>) {
                w.u64(v._vpc_id).u64(v._server_id).u64(v._version);
            } else if constexpr (std::is_same_v<T, create_security_group_command>) {
                w.str(v._account).u64(v._group_id).u64(v._vpc_id).str(v._name);
                w.str(v._description).u64(v._egress_rule_id);
                put(w, v._tags);
            } else if constexpr (std::is_same_v<T, delete_security_group_command>) {
                w.str(v._account).u64(v._group_id);
            } else if constexpr (std::is_same_v<T, authorize_rules_command>) {
                w.str(v._account).u64(v._group_id);
                security_codec::put(w, v._rules);
                security_codec::put(w, v._limits);
            } else if constexpr (std::is_same_v<T, revoke_rules_command>) {
                w.str(v._account).u64(v._group_id).u8(static_cast<std::uint8_t>(v._direction));
                security_codec::put(w, v._rules);
                security_codec::put_ids(w, v._rule_ids);
            } else if constexpr (std::is_same_v<T, modify_rules_command>) {
                w.str(v._account).u64(v._group_id);
                security_codec::put(w, v._rules);
            } else if constexpr (std::is_same_v<T, rule_descriptions_command>) {
                w.str(v._account).u64(v._group_id).u8(static_cast<std::uint8_t>(v._direction));
                security_codec::put(w, v._rules);
            } else if constexpr (std::is_same_v<T, set_interface_groups_command>) {
                w.str(v._account).u64(v._interface_id).boolean(v._groups.has_value());
                if (v._groups) {
                    security_codec::put_ids(w, *v._groups);
                }
                security_codec::put(w, v._tracking);
                security_codec::put(w, v._limits);
            } else if constexpr (std::is_same_v<T, attach_internet_gateway_command> ||
                                 std::is_same_v<T, detach_internet_gateway_command>) {
                w.str(v._account).u64(v._vpc_id).u64(v._gateway_id);
            } else if constexpr (std::is_same_v<T, create_egress_gateway_command>) {
                w.str(v._account).u64(v._vpc_id).u64(v._gateway_id);
                put(w, v._tags);
            } else if constexpr (std::is_same_v<T, delete_egress_gateway_command>) {
                w.str(v._account).u64(v._gateway_id);
            } else if constexpr (std::is_same_v<T, create_nat_gateway_command>) {
                // The interface as its own encoded command, so its
                // trailing-field rules hold inside this one.
                w.str(v._account).u64(v._nat_id);
                w.bytes(encode_command(network_command{v._interface}));
            } else if constexpr (std::is_same_v<T, delete_nat_gateway_command>) {
                w.str(v._account).u64(v._nat_id);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_network_command(std::span<const std::byte> bytes)
    -> network_command {
    using namespace network_codec;
    codec::reader r(bytes);
    if (r.u8() != k_network_command_version) {
        throw ec2_codec_error("ec2 codec: unknown network command version");
    }
    network_command out;
    const auto index = r.u8();
    switch (index) {
        case 0: {
            create_vpc_command c;
            c._account = r.str();
            c._vpc_id = r.u64();
            c._vni = r.u32();
            c._block_association_id = r.u64();
            c._cidr = get4(r);
            c._ipv6 = get_block6(r);
            c._main_table_id = r.u64();
            c._main_association_id = r.u64();
            c._default = r.boolean();
            c._tags = get_tags(r);
            c._incarnation = r.remaining() > 0 ? r.u32() : 1;
            if (r.remaining() > 0) {
                c._default_group_id = r.u64();
                c._default_rule_ids = security_codec::get_ids(r);
            }
            out = std::move(c);
            break;
        }
        case 1: {
            delete_vpc_command c;
            c._account = r.str();
            c._vpc_id = r.u64();
            out = std::move(c);
            break;
        }
        case 2: {
            associate_vpc_cidr_command c;
            c._account = r.str();
            c._vpc_id = r.u64();
            c._association_id = r.u64();
            c._cidr = get4(r);
            if (r.boolean()) {
                c._ipv6 = get6(r);
            }
            out = std::move(c);
            break;
        }
        case 3: {
            disassociate_vpc_cidr_command c;
            c._account = r.str();
            c._association_id = r.u64();
            out = std::move(c);
            break;
        }
        case 4: {
            create_subnet_command c;
            c._account = r.str();
            c._subnet_id = r.u64();
            c._vpc_id = r.u64();
            c._zone = r.str();
            c._cidr = get4(r);
            c._ipv6 = get_block6(r);
            c._default_for_az = r.boolean();
            c._tags = get_tags(r);
            out = std::move(c);
            break;
        }
        case 5: {
            delete_subnet_command c;
            c._account = r.str();
            c._subnet_id = r.u64();
            out = std::move(c);
            break;
        }
        case 6: {
            modify_subnet_command c;
            c._account = r.str();
            c._subnet_id = r.u64();
            c._assign_ipv6_on_creation = r.boolean();
            out = std::move(c);
            break;
        }
        case 7: {
            associate_subnet_cidr_command c;
            c._account = r.str();
            c._subnet_id = r.u64();
            c._association_id = r.u64();
            c._prefix = get6(r);
            out = std::move(c);
            break;
        }
        case 8: {
            disassociate_subnet_cidr_command c;
            c._account = r.str();
            c._association_id = r.u64();
            out = std::move(c);
            break;
        }
        case 9: {
            create_route_table_command c;
            c._account = r.str();
            c._table_id = r.u64();
            c._vpc_id = r.u64();
            c._tags = get_tags(r);
            out = std::move(c);
            break;
        }
        case 10: {
            delete_route_table_command c;
            c._account = r.str();
            c._table_id = r.u64();
            out = std::move(c);
            break;
        }
        case 11: {
            associate_route_table_command c;
            c._account = r.str();
            c._association_id = r.u64();
            c._table_id = r.u64();
            c._subnet_id = r.u64();
            out = std::move(c);
            break;
        }
        case 12: {
            disassociate_route_table_command c;
            c._account = r.str();
            c._association_id = r.u64();
            out = std::move(c);
            break;
        }
        case 13: {
            replace_route_table_association_command c;
            c._account = r.str();
            c._association_id = r.u64();
            c._new_association_id = r.u64();
            c._table_id = r.u64();
            out = std::move(c);
            break;
        }
        case 14: {
            put_route_command c;
            c._account = r.str();
            c._table_id = r.u64();
            c._family = r.u8();
            c._prefix = get6(r);
            c._length = r.u8();
            c._interface_id = r.u64();
            c._instance_id = r.u64();
            c._replace = r.boolean();
            if (r.remaining() > 0) {
                c._gateway_kind = r.enumeration<route_target>(k_max_route_target);
                c._gateway_id = r.u64();
            }
            out = std::move(c);
            break;
        }
        case 15: {
            delete_route_command c;
            c._account = r.str();
            c._table_id = r.u64();
            c._family = r.u8();
            c._prefix = get6(r);
            c._length = r.u8();
            out = std::move(c);
            break;
        }
        case 16: {
            create_interface_command c;
            c._account = r.str();
            c._interface_id = r.u64();
            c._subnet_id = r.u64();
            c._mac = r.u64();
            c._description = r.str();
            c._ipv4 = get_list<std::uint32_t>(r, 4, [&r] { return r.u32(); });
            c._ipv4_count = r.u32();
            c._ipv6 = get_list<ipv6_address>(r, 16, [&r] { return get6(r); });
            c._ipv6_count = r.u32();
            c._ipv6_subnet_default = r.boolean();
            c._tags = get_tags(r);
            if (r.remaining() > 0) {
                c._groups = security_codec::get_ids(r);
                c._tracking = security_codec::get_tracking(r);
                c._enforced = r.boolean();
                c._limits = security_codec::get_limits(r);
            } else {
                c._enforced = false;
            }
            out = std::move(c);
            break;
        }
        case 17: {
            delete_interface_command c;
            c._account = r.str();
            c._interface_id = r.u64();
            out = std::move(c);
            break;
        }
        case 18: {
            attach_interface_command c;
            c._account = r.str();
            c._interface_id = r.u64();
            c._attachment = get_attachment(r);
            out = std::move(c);
            break;
        }
        case 19: {
            detach_interface_command c;
            c._account = r.str();
            c._attachment_id = r.u64();
            out = std::move(c);
            break;
        }
        case 20: {
            modify_interface_command c;
            c._account = r.str();
            c._interface_id = r.u64();
            if (r.boolean()) {
                c._source_dest_check = r.boolean();
            }
            if (r.boolean()) {
                c._description = r.str();
            }
            out = std::move(c);
            break;
        }
        case 21: {
            tag_resource_command c;
            c._account = r.str();
            c._resource = r.str();
            c._delete = r.boolean();
            c._tags = get_list<aws_ec2::tag>(r, 5, [&r] {
                aws_ec2::tag t;
                t.key = r.str();
                if (r.boolean()) {
                    t.value = r.str();
                }
                return t;
            });
            out = std::move(c);
            break;
        }
        case 22: {
            map_applied_command c;
            c._vpc_id = r.u64();
            c._server_id = r.u64();
            c._version = r.u64();
            out = c;
            break;
        }
        case 23: {
            create_security_group_command c;
            c._account = r.str();
            c._group_id = r.u64();
            c._vpc_id = r.u64();
            c._name = r.str();
            c._description = r.str();
            c._egress_rule_id = r.u64();
            c._tags = get_tags(r);
            out = std::move(c);
            break;
        }
        case 24: {
            delete_security_group_command c;
            c._account = r.str();
            c._group_id = r.u64();
            out = std::move(c);
            break;
        }
        case 25: {
            authorize_rules_command c;
            c._account = r.str();
            c._group_id = r.u64();
            c._rules = security_codec::get_rules(r);
            c._limits = security_codec::get_limits(r);
            out = std::move(c);
            break;
        }
        case 26: {
            revoke_rules_command c;
            c._account = r.str();
            c._group_id = r.u64();
            c._direction = r.enumeration<rule_direction>(k_max_rule_direction);
            c._rules = security_codec::get_rules(r);
            c._rule_ids = security_codec::get_ids(r);
            out = std::move(c);
            break;
        }
        case 27: {
            modify_rules_command c;
            c._account = r.str();
            c._group_id = r.u64();
            c._rules = security_codec::get_rules(r);
            out = std::move(c);
            break;
        }
        case 28: {
            rule_descriptions_command c;
            c._account = r.str();
            c._group_id = r.u64();
            c._direction = r.enumeration<rule_direction>(k_max_rule_direction);
            c._rules = security_codec::get_rules(r);
            out = std::move(c);
            break;
        }
        case 29: {
            set_interface_groups_command c;
            c._account = r.str();
            c._interface_id = r.u64();
            if (r.boolean()) {
                c._groups = security_codec::get_ids(r);
            }
            c._tracking = security_codec::get_tracking(r);
            c._limits = security_codec::get_limits(r);
            out = std::move(c);
            break;
        }
        case 30:
        case 31: {
            const auto account = r.str();
            const auto vpc = r.u64();
            const auto gateway = r.u64();
            if (index == 30) {
                out = attach_internet_gateway_command{account, vpc, gateway};
            } else {
                out = detach_internet_gateway_command{account, vpc, gateway};
            }
            break;
        }
        case 32: {
            create_egress_gateway_command c;
            c._account = r.str();
            c._vpc_id = r.u64();
            c._gateway_id = r.u64();
            c._tags = get_tags(r);
            out = std::move(c);
            break;
        }
        case 33: {
            delete_egress_gateway_command c;
            c._account = r.str();
            c._gateway_id = r.u64();
            out = std::move(c);
            break;
        }
        case 34: {
            create_nat_gateway_command c;
            c._account = r.str();
            c._nat_id = r.u64();
            const auto inner = r.bytes();
            auto cmd = decode_network_command(inner);
            if (!std::holds_alternative<create_interface_command>(cmd)) {
                throw ec2_codec_error("ec2 codec: a NAT gateway command holds no interface");
            }
            c._interface = std::get<create_interface_command>(std::move(cmd));
            out = std::move(c);
            break;
        }
        case 35: {
            delete_nat_gateway_command c;
            c._account = r.str();
            c._nat_id = r.u64();
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown network command");
    }
    r.expect_end("network command");
    return out;
}

[[nodiscard]] inline auto encode_network_result(const network_result& res)
    -> std::vector<std::byte> {
    using namespace network_codec;
    codec::writer w;
    w.str(res._code).str(res._message).boolean(res._duplicate).u64(res._vpc_id).u32(res._vni);
    w.u64(res._config_version).u64(res._map_version);
    put_list(w, res._servers, [&w](std::uint64_t s) { w.u64(s); });
    put_list(w, res._ipv4, [&w](std::uint32_t a) { w.u32(a); });
    put_list(w, res._ipv6, [&w](const ipv6_address& a) { put(w, a); });
    w.u64(res._interface_id).u64(res._mac).u32(res._incarnation).u64(res._policy_version);
    return w.take();
}

[[nodiscard]] inline auto decode_network_result(std::span<const std::byte> bytes)
    -> network_result {
    using namespace network_codec;
    codec::reader r(bytes);
    network_result out;
    out._code = r.str();
    out._message = r.str();
    out._duplicate = r.boolean();
    out._vpc_id = r.u64();
    out._vni = r.u32();
    out._config_version = r.u64();
    out._map_version = r.u64();
    out._servers = get_list<std::uint64_t>(r, 8, [&r] { return r.u64(); });
    out._ipv4 = get_list<std::uint32_t>(r, 4, [&r] { return r.u32(); });
    out._ipv6 = get_list<ipv6_address>(r, 16, [&r] { return get6(r); });
    out._interface_id = r.u64();
    out._mac = r.u64();
    out._incarnation = r.u32();
    out._policy_version = r.u64();
    r.expect_end("network result");
    return out;
}

// ---- the state machine ---------------------------------------------------------

class network_state_machine {
public:
    // ---- kythira::state_machine -------------------------------------------

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        network_command c;
        try {
            c = decode_network_command(command);
        } catch (const ec2_codec_error&) {
            return encode_network_result(
                fail(aws_ec2::codes::invalid_parameter_value, "The command does not decode."));
        }
        return encode_network_result(std::visit([this](const auto& v) { return apply_one(v); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte>;
    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void;

    // ---- queries -------------------------------------------------------------

    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }
    [[nodiscard]] auto vpcs() const -> const std::map<std::uint64_t, vpc_record>& { return _vpcs; }
    [[nodiscard]] auto subnets() const -> const std::map<std::uint64_t, subnet_record>& {
        return _subnets;
    }
    [[nodiscard]] auto tables() const -> const std::map<std::uint64_t, route_table_record>& {
        return _tables;
    }
    [[nodiscard]] auto associations() const
        -> const std::map<std::uint64_t, route_table_association>& {
        return _associations;
    }
    [[nodiscard]] auto interfaces() const -> const std::map<std::uint64_t, interface_record>& {
        return _interfaces;
    }

    [[nodiscard]] auto find_vpc(std::uint64_t id) const -> const vpc_record* {
        return find(_vpcs, id);
    }
    [[nodiscard]] auto find_subnet(std::uint64_t id) const -> const subnet_record* {
        return find(_subnets, id);
    }
    [[nodiscard]] auto find_table(std::uint64_t id) const -> const route_table_record* {
        return find(_tables, id);
    }
    [[nodiscard]] auto find_interface(std::uint64_t id) const -> const interface_record* {
        return find(_interfaces, id);
    }
    [[nodiscard]] auto security_groups() const
        -> const std::map<std::uint64_t, security_group_record>& {
        return _groups;
    }
    [[nodiscard]] auto find_group(std::uint64_t id) const -> const security_group_record* {
        return find(_groups, id);
    }
    [[nodiscard]] auto egress_gateways() const
        -> const std::map<std::uint64_t, egress_gateway_record>& {
        return _egress_gateways;
    }
    [[nodiscard]] auto nat_gateways() const -> const std::map<std::uint64_t, nat_gateway_entry>& {
        return _nat_gateways;
    }
    [[nodiscard]] auto find_nat_gateway(std::uint64_t id) const -> const nat_gateway_entry* {
        return find(_nat_gateways, id);
    }
    /// The NAT gateway owning `interface_id`, or nullptr.
    [[nodiscard]] auto nat_of_interface(std::uint64_t interface_id) const
        -> const nat_gateway_entry* {
        for (const auto& [_, n] : _nat_gateways) {
            if (n._interface_id == interface_id) {
                return &n;
            }
        }
        return nullptr;
    }
    [[nodiscard]] auto find_egress_gateway(std::uint64_t id) const -> const egress_gateway_record* {
        return find(_egress_gateways, id);
    }
    /// The VPC's group called `name`, if any.
    [[nodiscard]] auto group_named(const vpc_record& v, std::string_view name) const
        -> const security_group_record* {
        for (const auto id : v._groups) {
            const auto& g = _groups.at(id);
            if (g._name == name) {
                return &g;
            }
        }
        return nullptr;
    }

    /// Why one server's `SecurityPolicy` frame for the VPC would break
    /// antikythera's bounds, or why an interface's groups hold too many
    /// rules (Requirements 20.4 and 20.10); nullopt when every frame fits.
    /// `extra` counts as attached to `server` (placement's question).
    [[nodiscard]] auto policy_refusal(const vpc_record& v,
                                      std::optional<std::pair<std::uint64_t, std::uint64_t>> extra =
                                          std::nullopt) const -> std::optional<aws_ec2::error>;

    /// Whether attaching `interface_id` to `server_id` keeps that server's
    /// frame for its VPC within bounds: placement treats a server it would
    /// not as without capacity (Requirement 20.10).
    [[nodiscard]] auto policy_fits(std::uint64_t interface_id, std::uint64_t server_id) const
        -> bool {
        const auto* i = find_interface(interface_id);
        if (i == nullptr) {
            return false;
        }
        return !policy_refusal(_vpcs.at(i->_vpc_id), std::pair{interface_id, server_id});
    }

    /// The table a subnet's traffic follows: its association's, or the main one.
    [[nodiscard]] auto table_of(const subnet_record& s) const -> const route_table_record* {
        for (const auto& [_, a] : _associations) {
            if (a._subnet_id == s._id) {
                return find_table(a._table_id);
            }
        }
        const auto* v = find_vpc(s._vpc_id);
        return v == nullptr ? nullptr : find_table(v->_main_table_id);
    }

    /// The explicit association of a subnet, if it has one.
    [[nodiscard]] auto association_of(std::uint64_t subnet_id) const
        -> const route_table_association* {
        for (const auto& [_, a] : _associations) {
            if (a._subnet_id == subnet_id) {
                return &a;
            }
        }
        return nullptr;
    }

    /// `DescribeRouteTables`' state: an interface route is `blackhole` while
    /// its interface is detached or gone (Requirement 11.8).
    /// A gateway route is `blackhole` while its gateway is detached or
    /// deleted (Requirement 19.4).
    [[nodiscard]] auto route_active(const route_record& r, const vpc_record& v) const -> bool {
        if (r._target == route_target::internet_gateway) {
            return v._internet_gateway_id != 0 && v._internet_gateway_id == r._interface_id;
        }
        if (r._target == route_target::egress_only_internet_gateway) {
            return v._egress_gateway_id != 0 && v._egress_gateway_id == r._interface_id;
        }
        if (r._target == route_target::nat_gateway) {
            const auto* n = find(_nat_gateways, r._interface_id);
            return n != nullptr && n->_vpc_id == v._id;
        }
        return route_active(r);
    }
    [[nodiscard]] auto route_active(const route_record& r) const -> bool {
        if (r._target == route_target::local) {
            return true;
        }
        if (r._target != route_target::network_interface) {
            return false;  // a gateway route: ask with its VPC
        }
        const auto* i = find_interface(r._interface_id);
        return i != nullptr && i->_attachment.has_value();
    }

    /// The servers hosting an interface of the VPC, ascending.
    [[nodiscard]] auto members(const vpc_record& v) const -> std::vector<std::uint64_t> {
        std::set<std::uint64_t> s;
        for (const auto id : v._interfaces) {
            const auto& i = _interfaces.at(id);
            if (i._attachment) {
                s.insert(i._attachment->_server_id);
            }
        }
        return {s.begin(), s.end()};
    }

    /// Every member has applied the newest map version (Requirement 11.11).
    [[nodiscard]] auto converged(const vpc_record& v) const -> bool {
        for (const auto server : members(v)) {
            const auto it = v._applied.find(server);
            if (it == v._applied.end() || it->second < v._map_version) {
                return false;
            }
        }
        return true;
    }

private:
    /// Version 2 added each VPC's incarnation and MAC counter and free list
    /// (ec2-controller-scale task 6); version 3 security groups, each VPC's
    /// policy version and default group, and each interface's groups,
    /// tracking and enforcement (task 17b); version 4 each VPC's internet
    /// gateway and the egress-only gateways (task 17a); version 5 the NAT
    /// gateways' entries.
    static constexpr std::uint8_t k_snapshot_version = 5;

    std::map<std::uint64_t, vpc_record> _vpcs{};
    std::map<std::uint64_t, subnet_record> _subnets{};
    std::map<std::uint64_t, route_table_record> _tables{};
    std::map<std::uint64_t, route_table_association> _associations{};
    std::map<std::uint64_t, interface_record> _interfaces{};
    std::map<std::uint64_t, security_group_record> _groups{};
    std::map<std::uint64_t, egress_gateway_record> _egress_gateways{};
    std::map<std::uint64_t, nat_gateway_entry> _nat_gateways{};
    std::uint64_t _last_applied = 0;

    template<class M>
    [[nodiscard]] static auto find(const M& m, std::uint64_t id) -> const typename M::mapped_type* {
        const auto it = m.find(id);
        return it == m.end() ? nullptr : &it->second;
    }
    template<class M>
    [[nodiscard]] static auto find(M& m, std::uint64_t id) -> typename M::mapped_type* {
        const auto it = m.find(id);
        return it == m.end() ? nullptr : &it->second;
    }

    static auto fail(std::string_view code, std::string message) -> network_result {
        network_result r;
        r._code = std::string(code);
        r._message = std::move(message);
        return r;
    }
    static auto fail(const aws_ec2::error& e) -> network_result { return fail(e.code, e.message); }

    // Lookups that read another account's resource as absent.
    template<class R> static auto owned(R* r, std::string_view account) -> R* {
        return r != nullptr && r->_account == account ? r : nullptr;
    }
    auto vpc_of(std::uint64_t id, std::string_view account) -> vpc_record* {
        return owned(find(_vpcs, id), account);
    }
    auto subnet_of(std::uint64_t id, std::string_view account) -> subnet_record* {
        return owned(find(_subnets, id), account);
    }
    auto table_of_id(std::uint64_t id, std::string_view account) -> route_table_record* {
        return owned(find(_tables, id), account);
    }
    auto interface_of(std::uint64_t id, std::string_view account) -> interface_record* {
        return owned(find(_interfaces, id), account);
    }
    auto group_of(std::uint64_t id, std::string_view account) -> security_group_record* {
        return owned(find(_groups, id), account);
    }
    static auto group_not_found(std::uint64_t id) -> network_result {
        return fail("InvalidGroup.NotFound",
                    "The security group '" + id_text("sg-", id) + "' does not exist");
    }
    /// A rule's peer as EC2's messages show it.
    static auto peer_text(const security_group_rule& r) -> std::string {
        if (r._family == k_peer_group) {
            return id_text("sg-", r._peer_group);
        }
        std::array<char, INET6_ADDRSTRLEN> buf{};
        if (inet_ntop(r._family == 4 ? AF_INET : AF_INET6, r._prefix.data(), buf.data(),
                      buf.size()) == nullptr) {
            return {};
        }
        return std::string(buf.data()) + "/" + std::to_string(r._length);
    }
    /// Checks a rule's peer group: of this account and VPC (Requirement
    /// 20.3; another VPC's is UnsupportedOperation, another account's reads
    /// as not found).
    [[nodiscard]] auto check_peer(const security_group_record& g,
                                  const security_group_rule& r) const
        -> std::optional<network_result> {
        if (r._family != k_peer_group || r._peer_group == g._id) {
            return std::nullopt;
        }
        const auto* p = find(_groups, r._peer_group);
        if (p == nullptr || p->_account != g._account) {
            return group_not_found(r._peer_group);
        }
        if (p->_vpc_id != g._vpc_id) {
            return fail(aws_ec2::codes::unsupported_operation,
                        "A rule may only name a security group of the same VPC.");
        }
        return std::nullopt;
    }
    static auto rule_limit() -> network_result {
        return fail("RulesPerSecurityGroupLimitExceeded",
                    "The maximum number of rules per security group has been reached.");
    }
    /// Sets an interface's groups (validated, ascending).
    auto check_interface_groups(const interface_record& i, std::vector<std::uint64_t>& groups,
                                const security_group_limits& limits) const
        -> std::optional<network_result> {
        std::ranges::sort(groups);
        const auto [first, last] = std::ranges::unique(groups);
        groups.erase(first, last);
        if (groups.empty()) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "A network interface needs at least one security group.");
        }
        if (groups.size() > std::min(limits._groups_per_interface, k_max_groups_per_interface)) {
            return fail("SecurityGroupsPerInterfaceLimitExceeded",
                        "The maximum number of security groups per interface has been reached.");
        }
        for (const auto id : groups) {
            const auto* g = find(_groups, id);
            if (g == nullptr || g->_account != i._account) {
                return group_not_found(id);
            }
            if (g->_vpc_id != i._vpc_id) {
                return fail(aws_ec2::codes::invalid_parameter_value,
                            "The security group '" + id_text("sg-", id) +
                                "' and the network interface belong to different VPCs.");
            }
        }
        return std::nullopt;
    }
    /// Keeps a change to the VPC's security state only when every frame
    /// still fits, putting `saved` back otherwise.
    auto keep_group_if_fits(vpc_record& v, security_group_record& g, security_group_record saved)
        -> std::optional<network_result> {
        if (auto e = policy_refusal(v)) {
            g = std::move(saved);
            return fail(*e);
        }
        return std::nullopt;
    }

    static auto vpc_not_found(std::uint64_t id) -> network_result {
        return fail("InvalidVpcID.NotFound",
                    "The vpc ID '" + id_text("vpc-", id) + "' does not exist");
    }
    static auto subnet_not_found(std::uint64_t id) -> network_result {
        return fail("InvalidSubnetID.NotFound",
                    "The subnet ID '" + id_text("subnet-", id) + "' does not exist");
    }
    static auto table_not_found(std::uint64_t id) -> network_result {
        return fail("InvalidRouteTableID.NotFound",
                    "The routeTable ID '" + id_text("rtb-", id) + "' does not exist");
    }
    static auto interface_not_found(std::uint64_t id) -> network_result {
        return fail("InvalidNetworkInterfaceID.NotFound",
                    "The networkInterface ID '" + id_text("eni-", id) + "' does not exist");
    }
    static auto association_not_found(std::uint64_t id, std::string_view prefix) -> network_result {
        return fail("InvalidAssociationID.NotFound",
                    "The association ID '" + id_text(prefix, id) + "' does not exist");
    }

    /// The EC2 form of an ID, for messages (the same text proto::ec2_id renders).
    static auto id_text(std::string_view prefix, std::uint64_t id) -> std::string {
        static constexpr std::string_view hex = "0123456789abcdef";
        std::string out(prefix);
        out.push_back('0');
        for (int s = 60; s >= 0; s -= 4) {
            out.push_back(hex[(id >> static_cast<unsigned>(s)) & 0xFU]);
        }
        return out;
    }

    auto config_changed(vpc_record& v) -> network_result {
        ++v._config_version;
        network_result r;
        r._vpc_id = v._id;
        r._vni = v._vni;
        r._config_version = v._config_version;
        r._map_version = v._map_version;
        r._incarnation = v._incarnation;
        r._policy_version = v._policy_version;
        r._servers = members(v);
        return r;
    }

    /// A change to what the VPC's `SecurityPolicy` frames carry.
    auto policy_changed(vpc_record& v) -> network_result {
        ++v._policy_version;
        return unchanged(v);
    }

    auto map_changed(vpc_record& v, std::optional<std::uint64_t> also = std::nullopt)
        -> network_result {
        ++v._map_version;
        network_result r;
        r._vpc_id = v._id;
        r._vni = v._vni;
        r._config_version = v._config_version;
        r._map_version = v._map_version;
        r._incarnation = v._incarnation;
        r._policy_version = v._policy_version;
        r._servers = members(v);
        if (also && !std::ranges::binary_search(r._servers, *also)) {
            r._servers.insert(std::ranges::upper_bound(r._servers, *also), *also);
        }
        return r;
    }

    [[nodiscard]] auto unchanged(const vpc_record& v, bool duplicate = false) const
        -> network_result {
        network_result r;
        r._duplicate = duplicate;
        r._vpc_id = v._id;
        r._vni = v._vni;
        r._config_version = v._config_version;
        r._map_version = v._map_version;
        r._incarnation = v._incarnation;
        r._policy_version = v._policy_version;
        r._servers = members(v);
        return r;
    }

    // ---- routes -------------------------------------------------------------

    static auto local_route4(const ipv4_cidr& c) -> route_record {
        route_record r;
        r._family = 4;
        r._prefix.at(0) = static_cast<std::uint8_t>(c._prefix >> 24U);
        r._prefix.at(1) = static_cast<std::uint8_t>(c._prefix >> 16U);
        r._prefix.at(2) = static_cast<std::uint8_t>(c._prefix >> 8U);
        r._prefix.at(3) = static_cast<std::uint8_t>(c._prefix);
        r._length = c._length;
        return r;
    }
    static auto local_route6(const ipv6_address& p) -> route_record {
        route_record r;
        r._family = 6;
        r._prefix = p;
        r._length = k_vpc_ipv6_length;
        return r;
    }
    static auto insert_route(route_table_record& t, route_record r) -> void {
        t._routes.insert(std::ranges::upper_bound(t._routes, r, route_key_less), std::move(r));
    }
    [[nodiscard]] auto local_routes(const vpc_record& v) const -> std::vector<route_record> {
        std::vector<route_record> out;
        for (const auto& b : v._ipv4) {
            out.push_back(local_route4(b._cidr));
        }
        if (v._ipv6) {
            out.push_back(local_route6(v._ipv6->_prefix));
        }
        return out;
    }
    [[nodiscard]] auto route_count(const vpc_record& v) const -> std::size_t {
        std::size_t n = 0;
        for (const auto id : v._tables) {
            n += _tables.at(id)._routes.size();
        }
        return n;
    }
    static auto route_limit() -> network_result {
        return fail("RouteLimitExceeded",
                    "The maximum number of routes has been reached for the route table.");
    }

    [[nodiscard]] auto lowest_free_table_number(const vpc_record& v) const -> std::uint16_t {
        std::set<std::uint16_t> used;
        for (const auto id : v._tables) {
            used.insert(_tables.at(id)._number);
        }
        std::uint16_t n = 1;
        while (used.contains(n)) {
            ++n;
        }
        return n;
    }

    // ---- addresses ------------------------------------------------------------

    static auto make_pool(subnet_record& s) -> void {
        const auto size = s.size4();
        s._used4.assign((size + 63) / 64, 0);
        s._free4 = 0;
        for (std::uint32_t o = 0; o < size; ++o) {
            if (s.reserved4(o)) {
                s.set4(o, true);
            } else {
                ++s._free4;
            }
        }
    }
    static auto take4(subnet_record& s) -> std::optional<std::uint32_t> {
        const auto size = s.size4();
        for (std::uint32_t o = 0; o < size; ++o) {
            if (!s.used4(o)) {
                s.set4(o, true);
                --s._free4;
                return s._cidr._prefix + o;
            }
        }
        return std::nullopt;
    }
    static auto release4(subnet_record& s, std::uint32_t a) -> void {
        const auto o = a - s._cidr._prefix;
        if (o < s.size4() && !s.reserved4(o) && s.used4(o)) {
            s.set4(o, false);
            ++s._free4;
        }
    }
    static auto release6(subnet_record& s, const ipv6_address& a) -> void {
        s._used6.erase(network_detail::low64(a));
    }

    [[nodiscard]] auto vpc_addresses(const vpc_record& v, std::uint8_t family) const
        -> std::size_t {
        std::size_t n = 0;
        for (const auto id : v._interfaces) {
            const auto& i = _interfaces.at(id);
            n += family == 4 ? i._ipv4.size() : i._ipv6.size();
        }
        return n;
    }

    // ---- apply ------------------------------------------------------------------

    auto apply_one(const create_vpc_command& c) -> network_result;
    auto apply_one(const delete_vpc_command& c) -> network_result;
    auto apply_one(const associate_vpc_cidr_command& c) -> network_result;
    auto apply_one(const disassociate_vpc_cidr_command& c) -> network_result;
    auto apply_one(const create_subnet_command& c) -> network_result;
    auto apply_one(const delete_subnet_command& c) -> network_result;
    auto apply_one(const modify_subnet_command& c) -> network_result;
    auto apply_one(const associate_subnet_cidr_command& c) -> network_result;
    auto apply_one(const disassociate_subnet_cidr_command& c) -> network_result;
    auto apply_one(const create_route_table_command& c) -> network_result;
    auto apply_one(const delete_route_table_command& c) -> network_result;
    auto apply_one(const associate_route_table_command& c) -> network_result;
    auto apply_one(const disassociate_route_table_command& c) -> network_result;
    auto apply_one(const replace_route_table_association_command& c) -> network_result;
    auto apply_one(const put_route_command& c) -> network_result;
    auto apply_one(const delete_route_command& c) -> network_result;
    auto apply_one(const create_interface_command& c) -> network_result;
    auto apply_one(const delete_interface_command& c) -> network_result;
    auto apply_one(const attach_interface_command& c) -> network_result;
    auto apply_one(const detach_interface_command& c) -> network_result;
    auto apply_one(const modify_interface_command& c) -> network_result;
    auto apply_one(const tag_resource_command& c) -> network_result;
    auto apply_one(const map_applied_command& c) -> network_result;
    auto apply_one(const create_security_group_command& c) -> network_result;
    auto apply_one(const delete_security_group_command& c) -> network_result;
    auto apply_one(const authorize_rules_command& c) -> network_result;
    auto apply_one(const revoke_rules_command& c) -> network_result;
    auto apply_one(const modify_rules_command& c) -> network_result;
    auto apply_one(const rule_descriptions_command& c) -> network_result;
    auto apply_one(const set_interface_groups_command& c) -> network_result;
    auto apply_one(const attach_internet_gateway_command& c) -> network_result;
    auto apply_one(const detach_internet_gateway_command& c) -> network_result;
    auto apply_one(const create_egress_gateway_command& c) -> network_result;
    auto apply_one(const delete_egress_gateway_command& c) -> network_result;
    auto apply_one(const create_nat_gateway_command& c) -> network_result;
    auto apply_one(const delete_nat_gateway_command& c) -> network_result;

    auto check_vpc_block(const vpc_record* v, const ipv4_cidr& c) const
        -> std::optional<aws_ec2::error>;

    /// The VPC's next free MAC: the counter until it runs out, then the
    /// free list oldest first, skipping any an interface holds (one a
    /// caller chose, or one given out before MACs were per VPC).
    static auto take_mac(vpc_record& v) -> std::optional<std::uint64_t> {
        while (v._next_mac <= k_vpc_mac_last) {
            const auto mac = k_vpc_mac_prefix | v._next_mac++;
            if (!v._macs.contains(mac)) {
                return mac;
            }
        }
        while (!v._free_macs.empty()) {
            const auto mac = v._free_macs.front();
            v._free_macs.pop_front();
            if (!v._macs.contains(mac)) {
                return mac;
            }
        }
        return std::nullopt;
    }
};

// ---- apply: VPCs ---------------------------------------------------------------

inline auto network_state_machine::check_vpc_block(const vpc_record* v, const ipv4_cidr& c) const
    -> std::optional<aws_ec2::error> {
    using network_detail::err;
    if (c._length < k_min_ipv4_length || c._length > k_max_ipv4_length) {
        return err("InvalidVpc.Range",
                   "The CIDR block size must be between a /16 netmask and "
                   "/28 netmask.");
    }
    if (!network_detail::host_bits_clear(c)) {
        return err(aws_ec2::codes::invalid_parameter_value,
                   "The CIDR block has bits set past its prefix length.");
    }
    if (v != nullptr) {
        for (const auto& b : v->_ipv4) {
            if (network_detail::overlap4(b._cidr, c)) {
                return err("InvalidVpc.Range",
                           "The CIDR block conflicts with a CIDR block of the VPC.");
            }
        }
    }
    return std::nullopt;
}

inline auto network_state_machine::apply_one(const create_vpc_command& c) -> network_result {
    if (const auto* v = find(_vpcs, c._vpc_id)) {
        return unchanged(*v, true);
    }
    if (c._account.empty() || c._vpc_id == 0 || c._vni == 0 || c._block_association_id == 0 ||
        c._main_table_id == 0 || c._main_association_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The VPC is missing an identifier.");
    }
    if (_tables.contains(c._main_table_id)) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The main table ID is in use.");
    }
    for (const auto& [_, v] : _vpcs) {
        if (v._vni == c._vni) {
            return fail(aws_ec2::codes::invalid_parameter_value, "The VNI is in use.");
        }
    }
    if (auto e = check_vpc_block(nullptr, c._cidr)) {
        return fail(*e);
    }
    if (c._ipv6 && (c._ipv6->_association_id == 0 || !network_detail::host_bits_clear(ipv6_cidr{
                                                         c._ipv6->_prefix, k_vpc_ipv6_length}))) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The IPv6 block is not a /56.");
    }
    if (c._default_group_id != 0 &&
        (_groups.contains(c._default_group_id) ||
         c._default_rule_ids.size() != (c._ipv6 ? 3U : 2U) ||
         std::ranges::count(c._default_rule_ids, std::uint64_t{0}) != 0)) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "The default security group's identifiers are missing or in use.");
    }
    vpc_record v;
    v._id = c._vpc_id;
    v._account = c._account;
    v._vni = c._vni;
    v._default = c._default;
    v._ipv4.push_back({c._block_association_id, c._cidr});
    v._ipv6 = c._ipv6;
    v._main_table_id = c._main_table_id;
    v._main_association_id = c._main_association_id;
    v._tags = c._tags;
    v._map_version = 1;
    v._incarnation = c._incarnation == 0 ? 1 : c._incarnation;
    v._tables.insert(c._main_table_id);

    route_table_record t;
    t._id = c._main_table_id;
    t._vpc_id = c._vpc_id;
    t._account = c._account;
    t._number = 1;
    t._main = true;
    for (auto r : local_routes(v)) {
        insert_route(t, std::move(r));
    }
    _tables.emplace(t._id, std::move(t));
    if (c._default_group_id != 0) {
        // The default group (Requirement 20.2): everything in from its own
        // members, everything out.
        security_group_record g;
        g._id = c._default_group_id;
        g._vpc_id = v._id;
        g._account = c._account;
        g._name = "default";
        g._description = "default VPC security group";
        g._default = true;
        security_group_rule in;
        in._id = c._default_rule_ids.at(0);
        in._direction = rule_direction::ingress;
        in._all_protocols = true;
        in._family = k_peer_group;
        in._peer_group = g._id;
        g.insert(in);
        security_group_rule out4;
        out4._id = c._default_rule_ids.at(1);
        out4._direction = rule_direction::egress;
        out4._all_protocols = true;
        g.insert(out4);
        if (c._ipv6) {
            auto out6 = out4;
            out6._id = c._default_rule_ids.at(2);
            out6._family = 6;
            g.insert(out6);
        }
        v._default_group_id = g._id;
        v._groups.insert(g._id);
        _groups.emplace(g._id, std::move(g));
    }
    v._policy_version = 1;
    auto& stored = _vpcs.emplace(v._id, std::move(v)).first->second;
    return config_changed(stored);
}

inline auto network_state_machine::apply_one(const delete_vpc_command& c) -> network_result {
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    // Its default group goes with it (Requirement 20.5); any other group
    // is a dependency, as on EC2.
    if (!v->_subnets.empty() || !v->_interfaces.empty() || v->_tables.size() > 1 ||
        v->_groups.size() > (v->_default_group_id != 0 ? 1U : 0U) || v->_internet_gateway_id != 0 ||
        v->_egress_gateway_id != 0) {
        return fail("DependencyViolation", "The vpc '" + id_text("vpc-", v->_id) +
                                               "' has dependencies and cannot be deleted.");
    }
    network_result r;
    r._vpc_id = v->_id;
    r._vni = v->_vni;
    r._config_version = v->_config_version;
    r._map_version = v->_map_version;
    r._incarnation = v->_incarnation;
    // Every server that ever applied one of its maps may still hold the
    // VNI: the catalog's quarantine waits for each to report it gone.
    r._servers.assign(v->_holders.begin(), v->_holders.end());
    r._policy_version = v->_policy_version;
    _groups.erase(v->_default_group_id);
    _tables.erase(v->_main_table_id);
    _vpcs.erase(c._vpc_id);
    return r;
}

inline auto network_state_machine::apply_one(const associate_vpc_cidr_command& c)
    -> network_result {
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (c._association_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The association ID is missing.");
    }
    const auto already = std::ranges::any_of(
        v->_ipv4, [&](const auto& b) { return b._association_id == c._association_id; });
    if (already || (v->_ipv6 && v->_ipv6->_association_id == c._association_id)) {
        return unchanged(*v, true);
    }
    // Every table gains the block's local route.
    if (route_count(*v) + v->_tables.size() > k_max_vpc_routes) {
        return route_limit();
    }
    if (c._ipv6) {
        if (v->_ipv6) {
            return fail("CidrLimitExceeded", "The VPC already has an IPv6 CIDR block.");
        }
        v->_ipv6 = ipv6_block{c._association_id, *c._ipv6};
        for (const auto id : v->_tables) {
            insert_route(_tables.at(id), local_route6(*c._ipv6));
        }
        return config_changed(*v);
    }
    if (v->_ipv4.size() >= k_max_vpc_ipv4_blocks) {
        return fail("CidrLimitExceeded",
                    "The maximum number of IPv4 CIDR blocks has been reached for the VPC.");
    }
    if (auto e = check_vpc_block(v, c._cidr)) {
        return fail(*e);
    }
    v->_ipv4.push_back({c._association_id, c._cidr});
    for (const auto id : v->_tables) {
        insert_route(_tables.at(id), local_route4(c._cidr));
    }
    return config_changed(*v);
}

inline auto network_state_machine::apply_one(const disassociate_vpc_cidr_command& c)
    -> network_result {
    for (auto& [_, v] : _vpcs) {
        if (v._account != c._account) {
            continue;
        }
        if (v._ipv6 && v._ipv6->_association_id == c._association_id) {
            for (const auto sid : v._subnets) {
                if (_subnets.at(sid)._ipv6) {
                    // EC2 refuses a block its subnets still use; the code is
                    // the one its documentation gives for a resource in the
                    // wrong state (task 19's fixtures pin it).
                    return fail("IncorrectState", "The IPv6 CIDR block is in use by a subnet.");
                }
            }
            const auto local = local_route6(v._ipv6->_prefix);
            for (const auto id : v._tables) {
                std::erase_if(_tables.at(id)._routes, [&](const route_record& r) {
                    return r._target == route_target::local && same_destination(r, local);
                });
            }
            v._ipv6.reset();
            return config_changed(v);
        }
        const auto it =
            std::ranges::find(v._ipv4, c._association_id, &vpc_ipv4_block::_association_id);
        if (it == v._ipv4.end()) {
            continue;
        }
        if (it == v._ipv4.begin()) {
            return fail("OperationNotPermitted",
                        "The primary IPv4 CIDR block of a VPC cannot be disassociated.");
        }
        for (const auto sid : v._subnets) {
            if (network_detail::inside4(_subnets.at(sid)._cidr, it->_cidr)) {
                return fail("IncorrectState", "The IPv4 CIDR block is in use by a subnet.");
            }
        }
        const auto local = local_route4(it->_cidr);
        for (const auto id : v._tables) {
            std::erase_if(_tables.at(id)._routes, [&](const route_record& r) {
                return r._target == route_target::local && same_destination(r, local);
            });
        }
        v._ipv4.erase(it);
        return config_changed(v);
    }
    return association_not_found(c._association_id, "vpc-cidr-assoc-");
}

// ---- apply: subnets --------------------------------------------------------------

inline auto network_state_machine::apply_one(const create_subnet_command& c) -> network_result {
    using network_detail::inside4;
    if (const auto* s = find(_subnets, c._subnet_id)) {
        return unchanged(_vpcs.at(s->_vpc_id), true);
    }
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (c._subnet_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The subnet ID is missing.");
    }
    if (v->_subnets.size() >= k_max_vpc_subnets) {
        return fail("SubnetLimitExceeded",
                    "The maximum number of subnets has been reached for the VPC.");
    }
    if (c._cidr._length < k_min_ipv4_length || c._cidr._length > k_max_ipv4_length ||
        !network_detail::host_bits_clear(c._cidr) ||
        std::ranges::none_of(v->_ipv4, [&](const auto& b) { return inside4(c._cidr, b._cidr); })) {
        return fail("InvalidSubnet.Range", "The CIDR is invalid.");
    }
    for (const auto sid : v->_subnets) {
        const auto& other = _subnets.at(sid);
        if (network_detail::overlap4(other._cidr, c._cidr)) {
            return fail("InvalidSubnet.Conflict", "The CIDR conflicts with another subnet.");
        }
    }
    if (c._ipv6) {
        if (!v->_ipv6) {
            return fail(aws_ec2::codes::invalid_parameter_value, "The VPC has no IPv6 CIDR block.");
        }
        const ipv6_cidr p{c._ipv6->_prefix, k_subnet_ipv6_length};
        if (c._ipv6->_association_id == 0 || !network_detail::host_bits_clear(p) ||
            !network_detail::inside6(p, {v->_ipv6->_prefix, k_vpc_ipv6_length})) {
            return fail("InvalidSubnet.Range", "The IPv6 CIDR is invalid.");
        }
        for (const auto sid : v->_subnets) {
            const auto& other = _subnets.at(sid);
            if (other._ipv6 && other._ipv6->_prefix == c._ipv6->_prefix) {
                return fail("InvalidSubnet.Conflict",
                            "The IPv6 CIDR conflicts with another subnet.");
            }
        }
    }
    subnet_record s;
    s._id = c._subnet_id;
    s._vpc_id = c._vpc_id;
    s._account = c._account;
    s._zone = c._zone;
    s._cidr = c._cidr;
    s._ipv6 = c._ipv6;
    s._default_for_az = c._default_for_az;
    s._tags = c._tags;
    make_pool(s);
    _subnets.emplace(s._id, std::move(s));
    v->_subnets.insert(c._subnet_id);
    return config_changed(*v);
}

inline auto network_state_machine::apply_one(const delete_subnet_command& c) -> network_result {
    auto* s = subnet_of(c._subnet_id, c._account);
    if (s == nullptr) {
        return subnet_not_found(c._subnet_id);
    }
    auto& v = _vpcs.at(s->_vpc_id);
    for (const auto id : v._interfaces) {
        if (_interfaces.at(id)._subnet_id == c._subnet_id) {
            return fail("DependencyViolation", "The subnet '" + id_text("subnet-", c._subnet_id) +
                                                   "' has dependencies and cannot be deleted.");
        }
    }
    std::erase_if(_associations,
                  [&](const auto& kv) { return kv.second._subnet_id == c._subnet_id; });
    v._subnets.erase(c._subnet_id);
    _subnets.erase(c._subnet_id);
    return config_changed(v);
}

inline auto network_state_machine::apply_one(const modify_subnet_command& c) -> network_result {
    auto* s = subnet_of(c._subnet_id, c._account);
    if (s == nullptr) {
        return subnet_not_found(c._subnet_id);
    }
    s->_assign_ipv6_on_creation = c._assign_ipv6_on_creation;
    // Not in the frame: antikythera sees the addresses, not the policy.
    return unchanged(_vpcs.at(s->_vpc_id));
}

inline auto network_state_machine::apply_one(const associate_subnet_cidr_command& c)
    -> network_result {
    auto* s = subnet_of(c._subnet_id, c._account);
    if (s == nullptr) {
        return subnet_not_found(c._subnet_id);
    }
    auto& v = _vpcs.at(s->_vpc_id);
    if (s->_ipv6) {
        if (s->_ipv6->_association_id == c._association_id) {
            return unchanged(v, true);
        }
        return fail("CidrLimitExceeded", "The subnet already has an IPv6 CIDR block.");
    }
    if (c._association_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The association ID is missing.");
    }
    if (!v._ipv6) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The VPC has no IPv6 CIDR block.");
    }
    const ipv6_cidr p{c._prefix, k_subnet_ipv6_length};
    if (!network_detail::host_bits_clear(p) ||
        !network_detail::inside6(p, {v._ipv6->_prefix, k_vpc_ipv6_length})) {
        return fail("InvalidSubnet.Range", "The IPv6 CIDR is invalid.");
    }
    for (const auto sid : v._subnets) {
        const auto& other = _subnets.at(sid);
        if (other._ipv6 && other._ipv6->_prefix == c._prefix) {
            return fail("InvalidSubnet.Conflict", "The IPv6 CIDR conflicts with another subnet.");
        }
    }
    s->_ipv6 = ipv6_block{c._association_id, c._prefix};
    s->_used6.clear();
    s->_next6 = k_first_ipv6_host;
    return config_changed(v);
}

inline auto network_state_machine::apply_one(const disassociate_subnet_cidr_command& c)
    -> network_result {
    for (auto& [_, s] : _subnets) {
        if (s._account != c._account || !s._ipv6 || s._ipv6->_association_id != c._association_id) {
            continue;
        }
        if (!s._used6.empty()) {
            return fail("IncorrectState", "The IPv6 CIDR block is in use by a network interface.");
        }
        s._ipv6.reset();
        s._assign_ipv6_on_creation = false;
        return config_changed(_vpcs.at(s._vpc_id));
    }
    return association_not_found(c._association_id, "subnet-cidr-assoc-");
}

// ---- apply: route tables -----------------------------------------------------------

inline auto network_state_machine::apply_one(const create_route_table_command& c)
    -> network_result {
    if (const auto* t = find(_tables, c._table_id)) {
        return unchanged(_vpcs.at(t->_vpc_id), true);
    }
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (c._table_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The route table ID is missing.");
    }
    if (v->_tables.size() >= k_max_vpc_route_tables) {
        return fail("RouteTableLimitExceeded",
                    "The maximum number of route tables has been reached for the VPC.");
    }
    const auto locals = local_routes(*v);
    if (route_count(*v) + locals.size() > k_max_vpc_routes) {
        return route_limit();
    }
    route_table_record t;
    t._id = c._table_id;
    t._vpc_id = c._vpc_id;
    t._account = c._account;
    t._number = lowest_free_table_number(*v);
    t._tags = c._tags;
    for (const auto& r : locals) {
        insert_route(t, r);
    }
    _tables.emplace(t._id, std::move(t));
    v->_tables.insert(c._table_id);
    return config_changed(*v);
}

inline auto network_state_machine::apply_one(const delete_route_table_command& c)
    -> network_result {
    auto* t = table_of_id(c._table_id, c._account);
    if (t == nullptr) {
        return table_not_found(c._table_id);
    }
    auto& v = _vpcs.at(t->_vpc_id);
    const auto associated = std::ranges::any_of(
        _associations, [&](const auto& kv) { return kv.second._table_id == c._table_id; });
    if (t->_main || associated) {
        return fail("DependencyViolation", "The routeTable '" + id_text("rtb-", c._table_id) +
                                               "' has dependencies and cannot be deleted.");
    }
    v._tables.erase(c._table_id);
    _tables.erase(c._table_id);
    return config_changed(v);
}

inline auto network_state_machine::apply_one(const associate_route_table_command& c)
    -> network_result {
    if (const auto* a = find(_associations, c._association_id)) {
        return unchanged(_vpcs.at(_tables.at(a->_table_id)._vpc_id), true);
    }
    auto* t = table_of_id(c._table_id, c._account);
    if (t == nullptr) {
        return table_not_found(c._table_id);
    }
    auto* s = subnet_of(c._subnet_id, c._account);
    if (s == nullptr) {
        return subnet_not_found(c._subnet_id);
    }
    if (c._association_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The association ID is missing.");
    }
    if (s->_vpc_id != t->_vpc_id) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "The route table and subnet belong to different networks.");
    }
    if (association_of(c._subnet_id) != nullptr) {
        return fail("Resource.AlreadyAssociated",
                    "The subnet '" + id_text("subnet-", c._subnet_id) +
                        "' is already associated with a route table.");
    }
    _associations.emplace(c._association_id,
                          route_table_association{c._association_id, c._table_id, c._subnet_id});
    return config_changed(_vpcs.at(t->_vpc_id));
}

inline auto network_state_machine::apply_one(const disassociate_route_table_command& c)
    -> network_result {
    for (const auto& [_, v] : _vpcs) {
        if (v._account == c._account && v._main_association_id == c._association_id) {
            // The main association moves (ReplaceRouteTableAssociation); it
            // is never dropped.
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "The main route table association cannot be disassociated.");
        }
    }
    const auto it = _associations.find(c._association_id);
    if (it == _associations.end() || _tables.at(it->second._table_id)._account != c._account) {
        return association_not_found(c._association_id, "rtbassoc-");
    }
    auto& v = _vpcs.at(_tables.at(it->second._table_id)._vpc_id);
    _associations.erase(it);
    return config_changed(v);
}

inline auto network_state_machine::apply_one(const replace_route_table_association_command& c)
    -> network_result {
    auto* t = table_of_id(c._table_id, c._account);
    if (t == nullptr) {
        return table_not_found(c._table_id);
    }
    auto& v = _vpcs.at(t->_vpc_id);
    if (c._new_association_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The association ID is missing.");
    }
    if (v._main_association_id == c._new_association_id ||
        _associations.contains(c._new_association_id)) {
        return unchanged(v, true);  // the retried move
    }
    if (v._main_association_id == c._association_id) {
        _tables.at(v._main_table_id)._main = false;
        t->_main = true;
        v._main_table_id = c._table_id;
        v._main_association_id = c._new_association_id;
        return config_changed(v);
    }
    const auto it = _associations.find(c._association_id);
    if (it == _associations.end() || _tables.at(it->second._table_id)._vpc_id != v._id) {
        return association_not_found(c._association_id, "rtbassoc-");
    }
    auto moved = it->second;
    _associations.erase(it);
    moved._id = c._new_association_id;
    moved._table_id = c._table_id;
    _associations.emplace(moved._id, moved);
    return config_changed(v);
}

// ---- apply: routes ------------------------------------------------------------------

inline auto network_state_machine::apply_one(const put_route_command& c) -> network_result {
    auto* t = table_of_id(c._table_id, c._account);
    if (t == nullptr) {
        return table_not_found(c._table_id);
    }
    auto& v = _vpcs.at(t->_vpc_id);
    route_record r;
    r._family = c._family;
    r._prefix = c._prefix;
    r._length = c._length;
    r._target = c._gateway_kind;
    r._origin = route_origin::create_route;
    if (c._gateway_kind == route_target::local) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The route target is invalid.");
    }
    if ((c._family != 4 && c._family != 6) || (c._family == 4 && c._length > 32) ||
        c._length > 128) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The destination is invalid.");
    }
    if (c._family == 4) {
        const ipv4_cidr d{(std::uint32_t{c._prefix[0]} << 24U) |
                              (std::uint32_t{c._prefix[1]} << 16U) |
                              (std::uint32_t{c._prefix[2]} << 8U) | c._prefix[3],
                          c._length};
        const bool tail_zero =
            std::all_of(c._prefix.begin() + 4, c._prefix.end(), [](auto b) { return b == 0; });
        if (!network_detail::host_bits_clear(d) || !tail_zero) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "The destination has bits set past its prefix length.");
        }
    } else if (!network_detail::host_bits_clear(ipv6_cidr{c._prefix, c._length})) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "The destination has bits set past its prefix length.");
    }
    for (const auto& l : local_routes(v)) {
        if (same_destination(l, r)) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "The route matches a local route of the VPC and cannot be changed.");
        }
    }
    // The target: a gateway of the VPC, an interface in the VPC, or the one
    // interface of an instance.
    std::uint64_t target = c._interface_id;
    if (c._gateway_kind == route_target::internet_gateway) {
        if (c._gateway_id == 0 || v._internet_gateway_id != c._gateway_id) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "route table " + id_text("rtb-", t->_id) + " and network gateway " +
                            id_text("igw-", c._gateway_id) + " belong to different networks");
        }
        target = c._gateway_id;
    } else if (c._gateway_kind == route_target::nat_gateway) {
        const auto* n = find(_nat_gateways, c._gateway_id);
        if (c._gateway_id == 0 || n == nullptr || n->_vpc_id != v._id) {
            return fail("InvalidNatGatewayID.NotFound",
                        "The nat gateway ID '" + id_text("nat-", c._gateway_id) +
                            "' does not exist in the VPC of " + id_text("rtb-", t->_id));
        }
        if (c._family != 4) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "A NAT gateway takes IPv4 destinations only.");
        }
        target = c._gateway_id;
    } else if (c._gateway_kind == route_target::egress_only_internet_gateway) {
        if (c._gateway_id == 0 || v._egress_gateway_id != c._gateway_id) {
            return fail("InvalidEgressOnlyInternetGatewayId.NotFound",
                        "The egress-only internet gateway '" + id_text("eigw-", c._gateway_id) +
                            "' does not exist in the VPC of " + id_text("rtb-", t->_id));
        }
        if (c._family != 6) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "An egress-only internet gateway takes IPv6 destinations only.");
        }
        target = c._gateway_id;
    } else if (c._instance_id != 0) {
        std::vector<std::uint64_t> found;
        for (const auto id : v._interfaces) {
            const auto& i = _interfaces.at(id);
            if (i._attachment && i._attachment->_instance_id == c._instance_id) {
                found.push_back(id);
            }
        }
        if (found.empty()) {
            return fail("InvalidInstanceID.NotFound", "The instance ID '" +
                                                          id_text("i-", c._instance_id) +
                                                          "' has no network interface in the VPC.");
        }
        if (found.size() > 1) {
            return fail("InvalidInstanceID",
                        "There are multiple interfaces attached to instance '" +
                            id_text("i-", c._instance_id) +
                            "'. Please specify an interface ID "
                            "for the operation instead.");
        }
        target = found.front();
        r._instance_id = c._instance_id;
    } else {
        const auto* i = owned(find(_interfaces, target), c._account);
        if (i == nullptr) {
            return interface_not_found(target);
        }
        if (i->_vpc_id != v._id) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "The network interface is not in the route table's VPC.");
        }
    }
    r._interface_id = target;
    const auto it =
        std::ranges::find_if(t->_routes, [&](const auto& x) { return same_destination(x, r); });
    if (c._replace) {
        if (it == t->_routes.end()) {
            return fail("InvalidRoute.NotFound",
                        "There is no route with that destination in "
                        "the route table.");
        }
        if (*it == r) {
            return unchanged(v, true);
        }
        *it = r;
    } else {
        if (it != t->_routes.end()) {
            if (*it == r) {
                return unchanged(v, true);  // the retried proposal
            }
            return fail("RouteAlreadyExists",
                        "The route identified by the destination already exists.");
        }
        const auto nic_routes = std::ranges::count_if(
            t->_routes, [](const auto& x) { return x._target != route_target::local; });
        if (static_cast<std::size_t>(nic_routes) >= k_max_table_nic_routes ||
            route_count(v) >= k_max_vpc_routes) {
            return route_limit();
        }
        insert_route(*t, r);
    }
    network_result res = config_changed(v);
    res._interface_id = target;
    return res;
}

inline auto network_state_machine::apply_one(const delete_route_command& c) -> network_result {
    auto* t = table_of_id(c._table_id, c._account);
    if (t == nullptr) {
        return table_not_found(c._table_id);
    }
    auto& v = _vpcs.at(t->_vpc_id);
    route_record key;
    key._family = c._family;
    key._prefix = c._prefix;
    key._length = c._length;
    const auto it =
        std::ranges::find_if(t->_routes, [&](const auto& x) { return same_destination(x, key); });
    if (it == t->_routes.end()) {
        return fail("InvalidRoute.NotFound",
                    "There is no route with that destination in the route table.");
    }
    if (it->_target == route_target::local) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "The local route of a VPC block cannot be deleted.");
    }
    t->_routes.erase(it);
    return config_changed(v);
}

// ---- apply: interfaces -----------------------------------------------------------------

inline auto network_state_machine::apply_one(const create_interface_command& c) -> network_result {
    if (const auto* i = find(_interfaces, c._interface_id)) {
        network_result r = unchanged(_vpcs.at(i->_vpc_id), true);
        r._ipv4 = i->_ipv4;
        r._ipv6 = i->_ipv6;
        r._mac = i->_mac;
        return r;
    }
    auto* s = subnet_of(c._subnet_id, c._account);
    if (s == nullptr) {
        return subnet_not_found(c._subnet_id);
    }
    auto& v = _vpcs.at(s->_vpc_id);
    if (c._interface_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The interface is missing an ID.");
    }
    if (v._interfaces.size() >= k_max_vpc_interfaces) {
        return fail("NetworkInterfaceLimitExceeded",
                    "The maximum number of network interfaces has been reached for the VPC.");
    }
    const std::size_t want4 = (c._ipv4.empty() ? 1 : c._ipv4.size()) + c._ipv4_count;
    std::size_t want6 = c._ipv6.size() + c._ipv6_count;
    if (want6 == 0 && c._ipv6_subnet_default && s->_ipv6 && s->_assign_ipv6_on_creation) {
        want6 = 1;
    }
    if (want4 > k_max_interface_addresses || want6 > k_max_interface_addresses) {
        return fail("PrivateIpAddressLimitExceeded",
                    "The number of addresses exceeds the limit for a network interface.");
    }
    if (vpc_addresses(v, 4) + want4 > k_max_vpc_addresses ||
        vpc_addresses(v, 6) + want6 > k_max_vpc_addresses) {
        return fail("PrivateIpAddressLimitExceeded",
                    "The maximum number of addresses has been reached for the VPC.");
    }
    if (want6 > 0 && !s->_ipv6) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The subnet has no IPv6 CIDR block.");
    }
    // Check every asked-for address before taking any, so a refusal changes nothing.
    std::set<std::uint32_t> asked4;
    for (const auto a : c._ipv4) {
        const auto o = a - s->_cidr._prefix;
        if (!network_detail::inside4(a, s->_cidr) || s->reserved4(o)) {
            return fail("InvalidParameterValue",
                        "The address is not an available address of the subnet.");
        }
        if (s->used4(o) || !asked4.insert(a).second) {
            return fail("InvalidIPAddress.InUse", "The address is already in use.");
        }
    }
    if (s->_free4 < want4) {
        return fail("InsufficientFreeAddressesInSubnet",
                    "There are not enough free addresses in the subnet.");
    }
    std::set<std::uint64_t> asked6;
    for (const auto& a : c._ipv6) {
        const auto host = network_detail::low64(a);
        if (!network_detail::prefix_match6(a, s->_ipv6->_prefix, k_subnet_ipv6_length) ||
            host < k_first_ipv6_host || host == ~std::uint64_t{0}) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "The IPv6 address is not an available address of the subnet.");
        }
        if (s->_used6.contains(host) || !asked6.insert(host).second) {
            return fail("InvalidIPAddress.InUse", "The IPv6 address is already in use.");
        }
    }
    // Checked last of the refusals: after the addresses, which EC2 names.
    if (c._mac != 0 && (v._macs.contains(c._mac) || c._mac == (k_vpc_mac_prefix | 0xFF'FF'FEU) ||
                        (c._mac & 0x01'00'00'00'00'00ULL) != 0)) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "The MAC address is in use in the VPC, or is not a unicast address.");
    }
    if (c._mac == k_card_mailbox_mac) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "The MAC address is reserved for the host's card mailbox.");
    }
    // Its groups: the asked-for ones, or the VPC's default (Requirement 20.2).
    std::vector<std::uint64_t> groups = c._groups;
    if (c._enforced) {
        if (groups.empty() && v._default_group_id != 0) {
            groups.push_back(v._default_group_id);
        }
        if (!groups.empty()) {
            interface_record probe;
            probe._account = c._account;
            probe._vpc_id = v._id;
            if (auto e = check_interface_groups(probe, groups, c._limits)) {
                return *e;
            }
        }
        if (c._tracking) {
            if (auto e = check_tracking(*c._tracking)) {
                return fail(*e);
            }
        }
    }
    const auto mac = c._mac != 0 ? std::optional{c._mac} : take_mac(v);
    if (!mac) {
        return fail("NetworkInterfaceLimitExceeded", "The VPC has no free MAC addresses.");
    }
    interface_record i;
    if (c._enforced) {
        i._groups = std::move(groups);
        i._tracking = c._tracking;
        i._enforced = true;
    }
    i._id = c._interface_id;
    i._vpc_id = v._id;
    i._subnet_id = s->_id;
    i._account = c._account;
    i._mac = *mac;
    v._macs.insert(*mac);
    i._description = c._description;
    i._tags = c._tags;
    for (const auto a : c._ipv4) {
        s->set4(a - s->_cidr._prefix, true);
        --s->_free4;
        i._ipv4.push_back(a);
    }
    while (i._ipv4.size() < want4) {
        i._ipv4.push_back(*take4(*s));
    }
    for (const auto& a : c._ipv6) {
        s->_used6.insert(network_detail::low64(a));
        i._ipv6.push_back(a);
    }
    while (i._ipv6.size() < want6) {
        while (s->_used6.contains(s->_next6)) {
            ++s->_next6;
        }
        s->_used6.insert(s->_next6);
        i._ipv6.push_back(network_detail::with_low64(s->_ipv6->_prefix, s->_next6++));
    }
    // Its memberships are part of the policy, though no frame lists it
    // until it is attached.
    const bool joined = !i._groups.empty();
    if (joined) {
        ++v._policy_version;
    }
    network_result r = unchanged(v);
    r._ipv4 = i._ipv4;
    r._ipv6 = i._ipv6;
    r._mac = i._mac;
    v._interfaces.insert(i._id);
    _interfaces.emplace(i._id, std::move(i));
    return r;
}

inline auto network_state_machine::apply_one(const delete_interface_command& c) -> network_result {
    auto* i = interface_of(c._interface_id, c._account);
    if (i == nullptr) {
        return interface_not_found(c._interface_id);
    }
    if (const auto* n = nat_of_interface(c._interface_id)) {
        // Requester-managed: it goes with its gateway (error code guessed).
        return fail("OperationNotPermitted",
                    "The network interface '" + id_text("eni-", c._interface_id) +
                        "' belongs to NAT gateway '" + id_text("nat-", n->_id) +
                        "' and is deleted with it.");
    }
    if (i->_attachment) {
        return fail("InvalidNetworkInterface.InUse", "The network interface '" +
                                                         id_text("eni-", c._interface_id) +
                                                         "' is currently in use.");
    }
    auto& v = _vpcs.at(i->_vpc_id);
    auto& s = _subnets.at(i->_subnet_id);
    for (const auto a : i->_ipv4) {
        release4(s, a);
    }
    for (const auto& a : i->_ipv6) {
        release6(s, a);
    }
    // Routes to it stay, and read as blackhole (Requirement 11.8).
    // Its MAC goes back to the VPC, behind every never-used one.
    v._macs.erase(i->_mac);
    if (vpc_mac_low(i->_mac) != 0) {
        v._free_macs.push_back(i->_mac);
    }
    if (!i->_groups.empty()) {
        ++v._policy_version;
    }
    v._interfaces.erase(c._interface_id);
    _interfaces.erase(c._interface_id);
    return unchanged(v);
}

inline auto network_state_machine::apply_one(const attach_interface_command& c) -> network_result {
    if (const auto* n = nat_of_interface(c._interface_id)) {
        return fail("OperationNotPermitted",
                    "The network interface '" + id_text("eni-", c._interface_id) +
                        "' belongs to NAT gateway '" + id_text("nat-", n->_id) + "'.");
    }
    auto* i = interface_of(c._interface_id, c._account);
    if (i == nullptr) {
        return interface_not_found(c._interface_id);
    }
    auto& v = _vpcs.at(i->_vpc_id);
    const auto& a = c._attachment;
    if (i->_attachment) {
        if (i->_attachment->_attachment_id == a._attachment_id) {
            return unchanged(v, true);
        }
        return fail("InvalidNetworkInterface.InUse", "The network interface '" +
                                                         id_text("eni-", c._interface_id) +
                                                         "' is currently in use.");
    }
    if (a._attachment_id == 0 || a._instance_id == 0 || a._server_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The attachment is incomplete.");
    }
    for (const auto id : v._interfaces) {
        const auto& other = _interfaces.at(id);
        if (other._attachment && other._attachment->_instance_id == a._instance_id &&
            other._attachment->_device_index == a._device_index) {
            return fail(aws_ec2::codes::invalid_parameter_value,
                        "Instance '" + id_text("i-", a._instance_id) +
                            "' already has an interface attached at device index " +
                            std::to_string(a._device_index) + ".");
        }
    }
    i->_attachment = a;
    // The server's frame now lists it: refused if that breaks its bounds.
    if (auto e = policy_refusal(v)) {
        i->_attachment.reset();
        return fail(*e);
    }
    if (!i->_groups.empty()) {
        ++v._policy_version;
    }
    return map_changed(v);
}

inline auto network_state_machine::apply_one(const detach_interface_command& c) -> network_result {
    for (auto& [_, i] : _interfaces) {
        if (i._account != c._account || !i._attachment ||
            i._attachment->_attachment_id != c._attachment_id) {
            continue;
        }
        const auto server = i._attachment->_server_id;
        i._attachment.reset();
        auto& v = _vpcs.at(i._vpc_id);
        if (!i._groups.empty()) {
            ++v._policy_version;
        }
        auto r = map_changed(v, server);
        if (!std::ranges::binary_search(members(v), server)) {
            v._applied.erase(server);
        }
        return r;
    }
    return fail(
        "InvalidAttachmentID.NotFound",
        "The attachment ID '" + id_text("eni-attach-", c._attachment_id) + "' does not exist");
}

inline auto network_state_machine::apply_one(const modify_interface_command& c) -> network_result {
    auto* i = interface_of(c._interface_id, c._account);
    if (i == nullptr) {
        return interface_not_found(c._interface_id);
    }
    auto& v = _vpcs.at(i->_vpc_id);
    if (c._description) {
        i->_description = *c._description;
    }
    if (c._source_dest_check && *c._source_dest_check != i->_source_dest_check) {
        i->_source_dest_check = *c._source_dest_check;
        if (i->_attachment) {
            return map_changed(v);  // the flag is in the signed mapping
        }
    }
    return unchanged(v);
}

// ---- apply: tags and reports -------------------------------------------------------

inline auto network_state_machine::apply_one(const tag_resource_command& c) -> network_result {
    tag_map* tags = nullptr;
    const vpc_record* v = nullptr;
    const auto parse = [&](std::string_view prefix) -> std::optional<std::uint64_t> {
        const std::string_view text = c._resource;
        if (!text.starts_with(prefix) || text.size() != prefix.size() + 17 ||
            text[prefix.size()] != '0') {
            return std::nullopt;
        }
        std::uint64_t id = 0;
        for (const char ch : text.substr(prefix.size() + 1)) {
            const auto d = ch >= '0' && ch <= '9'   ? ch - '0'
                           : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10
                                                    : -1;
            if (d < 0) {
                return std::nullopt;
            }
            id = (id << 4U) | static_cast<std::uint64_t>(d);
        }
        return id;
    };
    if (const auto id = parse("vpc-")) {
        if (auto* r = vpc_of(*id, c._account)) {
            tags = &r->_tags;
            v = r;
        }
    } else if (const auto sid = parse("subnet-")) {
        if (auto* r = subnet_of(*sid, c._account)) {
            tags = &r->_tags;
            v = &_vpcs.at(r->_vpc_id);
        }
    } else if (const auto tid = parse("rtb-")) {
        if (auto* r = table_of_id(*tid, c._account)) {
            tags = &r->_tags;
            v = &_vpcs.at(r->_vpc_id);
        }
    } else if (const auto nid = parse("eni-")) {
        if (auto* r = interface_of(*nid, c._account)) {
            tags = &r->_tags;
            v = &_vpcs.at(r->_vpc_id);
        }
    } else if (const auto gid = parse("sg-")) {
        if (auto* r = group_of(*gid, c._account)) {
            tags = &r->_tags;
            v = &_vpcs.at(r->_vpc_id);
        }
    } else if (const auto eid = parse("eigw-")) {
        if (auto* r = owned(find(_egress_gateways, *eid), c._account)) {
            tags = &r->_tags;
            v = &_vpcs.at(r->_vpc_id);
        }
    }
    if (tags == nullptr) {
        return fail("InvalidID", "The ID '" + c._resource + "' is not valid");
    }
    auto e = c._delete ? delete_tags(*tags, c._tags) : create_tags(*tags, c._tags);
    if (e) {
        return fail(*e);
    }
    return unchanged(*v);
}

inline auto network_state_machine::apply_one(const map_applied_command& c) -> network_result {
    auto* v = find(_vpcs, c._vpc_id);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (!std::ranges::binary_search(members(*v), c._server_id)) {
        return unchanged(*v);  // a late report from a server that left
    }
    v->_holders.insert(c._server_id);
    auto& applied = v->_applied[c._server_id];
    applied = std::max(applied, std::min(c._version, v->_map_version));
    return unchanged(*v);
}

// ---- apply: security groups -----------------------------------------------------

inline auto network_state_machine::policy_refusal(
    const vpc_record& v, std::optional<std::pair<std::uint64_t, std::uint64_t>> extra) const
    -> std::optional<aws_ec2::error> {
    using network_detail::err;
    // Per server: its enforced interfaces' groups, their rules, and its
    // tracking entries. VPC-wide: every attached member and membership,
    // since every server's frame lists all of them.
    struct server_load {
        std::set<std::uint64_t> groups{};
        std::size_t tracking = 0;
    };
    std::map<std::uint64_t, server_load> servers;
    std::size_t members = 0;
    std::size_t memberships = 0;
    for (const auto id : v._interfaces) {
        const auto& i = _interfaces.at(id);
        std::optional<std::uint64_t> server;
        if (i._attachment) {
            server = i._attachment->_server_id;
        } else if (extra && extra->first == id) {
            server = extra->second;
        }
        // Rules per direction across the interface's groups, attached or
        // not (Requirement 20.4).
        std::size_t in = 0;
        std::size_t out = 0;
        for (const auto g : i._groups) {
            const auto& rec = _groups.at(g);
            in += rec.count(rule_direction::ingress);
            out += rec.count(rule_direction::egress);
        }
        if (in > k_max_interface_rules || out > k_max_interface_rules) {
            return err("RulesPerSecurityGroupLimitExceeded",
                       "The security groups of network interface '" + id_text("eni-", id) +
                           "' would hold more than 1000 rules in one direction.");
        }
        if (!server || !i._enforced) {
            continue;
        }
        auto& load = servers[*server];
        ++load.tracking;
        load.groups.insert(i._groups.begin(), i._groups.end());
        if (!i._groups.empty()) {
            ++members;
            memberships += i._groups.size();
        }
    }
    if (members > k_max_policy_members || memberships > k_max_policy_memberships) {
        return err("SecurityGroupLimitExceeded",
                   "The VPC's security group memberships would exceed what a server can hold.");
    }
    for (const auto& [server, load] : servers) {
        if (load.groups.size() > k_max_policy_groups) {
            return err("SecurityGroupLimitExceeded",
                       "A server would host interfaces of more than 1024 security groups of "
                       "the VPC.");
        }
        if (load.tracking > k_max_policy_tracking) {
            return err("NetworkInterfaceLimitExceeded",
                       "A server would host more than 1024 network interfaces of the VPC.");
        }
        std::size_t rules = 0;
        for (const auto g : load.groups) {
            rules += _groups.at(g)._rules.size();
        }
        if (rules > k_max_policy_rules) {
            return err("RulesPerSecurityGroupLimitExceeded",
                       "A server would need more than 4096 security group rules of the VPC.");
        }
    }
    return std::nullopt;
}

inline auto network_state_machine::apply_one(const create_security_group_command& c)
    -> network_result {
    if (const auto* g = find(_groups, c._group_id)) {
        return unchanged(_vpcs.at(g->_vpc_id), true);
    }
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (c._group_id == 0 || c._egress_rule_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The group is missing an ID.");
    }
    if (c._name.empty() || c._name.size() > k_max_group_name || c._description.empty() ||
        c._description.size() > k_max_group_description) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "A group name and description are each 1 to 255 characters.");
    }
    // Checked here too, so no path makes one (the service refuses first).
    if (c._name.starts_with("sg-")) {
        return fail(aws_ec2::codes::invalid_parameter_value,
                    "Group names may not be in the format sg-*");
    }
    if (group_named(*v, c._name) != nullptr) {
        return fail("InvalidGroup.Duplicate", "The security group '" + c._name +
                                                  "' already exists for VPC '" +
                                                  id_text("vpc-", v->_id) + "'");
    }
    security_group_record g;
    g._id = c._group_id;
    g._vpc_id = v->_id;
    g._account = c._account;
    g._name = c._name;
    g._description = c._description;
    g._tags = c._tags;
    security_group_rule out;
    out._id = c._egress_rule_id;
    out._direction = rule_direction::egress;
    out._all_protocols = true;
    g.insert(out);
    v->_groups.insert(g._id);
    _groups.emplace(g._id, std::move(g));
    return policy_changed(*v);
}

inline auto network_state_machine::apply_one(const delete_security_group_command& c)
    -> network_result {
    auto* g = group_of(c._group_id, c._account);
    if (g == nullptr) {
        return group_not_found(c._group_id);
    }
    auto& v = _vpcs.at(g->_vpc_id);
    if (g->_default) {
        return fail("CannotDelete", "the specified group: \"" + id_text("sg-", g->_id) +
                                        "\" name: \"default\" cannot be deleted by a user");
    }
    const auto dependent = [&] {
        return fail("DependencyViolation",
                    "resource " + id_text("sg-", g->_id) + " has a dependent object");
    };
    for (const auto id : v._interfaces) {
        if (std::ranges::binary_search(_interfaces.at(id)._groups, g->_id)) {
            return dependent();
        }
    }
    for (const auto other : v._groups) {
        if (other == g->_id) {
            continue;
        }
        for (const auto& r : _groups.at(other)._rules) {
            if (r._family == k_peer_group && r._peer_group == g->_id) {
                return dependent();
            }
        }
    }
    v._groups.erase(g->_id);
    _groups.erase(c._group_id);
    return policy_changed(v);
}

inline auto network_state_machine::apply_one(const authorize_rules_command& c) -> network_result {
    auto* g = group_of(c._group_id, c._account);
    if (g == nullptr) {
        return group_not_found(c._group_id);
    }
    auto& v = _vpcs.at(g->_vpc_id);
    if (c._rules.empty()) {
        return fail("MissingParameter", "The request must contain the parameter ipPermissions");
    }
    // A retried proposal: every rule ID already there.
    if (std::ranges::all_of(c._rules,
                            [&](const auto& r) { return g->find_rule(r._id) != nullptr; })) {
        return unchanged(v, true);
    }
    auto saved = *g;
    for (const auto& r : c._rules) {
        if (r._id == 0 || g->find_rule(r._id) != nullptr) {
            *g = saved;
            return fail(aws_ec2::codes::invalid_parameter_value, "A rule ID is missing or in use.");
        }
        if (auto e = check_peer(*g, r)) {
            *g = saved;
            return *e;
        }
        if (g->find_same(r) != nullptr) {
            *g = saved;
            return fail("InvalidPermission.Duplicate",
                        "the specified rule \"" + rule_text(r, peer_text(r)) + "\" already exists");
        }
        g->insert(r);
        if (g->count(r._direction) > c._limits._rules_per_group) {
            *g = saved;
            return rule_limit();
        }
    }
    if (auto e = keep_group_if_fits(v, *g, std::move(saved))) {
        return *e;
    }
    return policy_changed(v);
}

inline auto network_state_machine::apply_one(const revoke_rules_command& c) -> network_result {
    auto* g = group_of(c._group_id, c._account);
    if (g == nullptr) {
        return group_not_found(c._group_id);
    }
    auto& v = _vpcs.at(g->_vpc_id);
    if (c._rules.empty() && c._rule_ids.empty()) {
        return fail("MissingParameter", "The request must contain the parameter ipPermissions");
    }
    std::set<std::uint64_t> gone;
    for (const auto& want : c._rules) {
        auto probe = want;
        probe._direction = c._direction;
        const auto* r = g->find_same(probe);
        if (r == nullptr) {
            return fail("InvalidPermission.NotFound",
                        "The specified rule does not exist in this security group.");
        }
        gone.insert(r->_id);
    }
    for (const auto id : c._rule_ids) {
        const auto* r = g->find_rule(id);
        if (r == nullptr || r->_direction != c._direction) {
            return fail("InvalidSecurityGroupRuleId.NotFound",
                        "The security group rule ID '" + id_text("sgr-", id) + "' does not exist");
        }
        gone.insert(id);
    }
    std::erase_if(g->_rules, [&](const auto& r) { return gone.contains(r._id); });
    return policy_changed(v);
}

inline auto network_state_machine::apply_one(const modify_rules_command& c) -> network_result {
    auto* g = group_of(c._group_id, c._account);
    if (g == nullptr) {
        return group_not_found(c._group_id);
    }
    auto& v = _vpcs.at(g->_vpc_id);
    auto saved = *g;
    for (const auto& want : c._rules) {
        const auto* old = g->find_rule(want._id);
        if (old == nullptr) {
            *g = saved;
            return fail(
                "InvalidSecurityGroupRuleId.NotFound",
                "The security group rule ID '" + id_text("sgr-", want._id) + "' does not exist");
        }
        auto r = want;
        r._direction = old->_direction;
        if (auto e = check_peer(*g, r)) {
            *g = saved;
            return *e;
        }
        std::erase_if(g->_rules, [&](const auto& x) { return x._id == r._id; });
        if (g->find_same(r) != nullptr) {
            *g = saved;
            return fail("InvalidPermission.Duplicate",
                        "the specified rule \"" + rule_text(r, peer_text(r)) + "\" already exists");
        }
        g->insert(std::move(r));
    }
    if (auto e = keep_group_if_fits(v, *g, std::move(saved))) {
        return *e;
    }
    return policy_changed(v);
}

inline auto network_state_machine::apply_one(const rule_descriptions_command& c) -> network_result {
    auto* g = group_of(c._group_id, c._account);
    if (g == nullptr) {
        return group_not_found(c._group_id);
    }
    auto& v = _vpcs.at(g->_vpc_id);
    auto saved = *g;
    for (const auto& want : c._rules) {
        security_group_rule* r = nullptr;
        if (want._id != 0) {
            const auto it = std::ranges::find(g->_rules, want._id, &security_group_rule::_id);
            if (it == g->_rules.end() || it->_direction != c._direction) {
                *g = saved;
                return fail("InvalidSecurityGroupRuleId.NotFound", "The security group rule ID '" +
                                                                       id_text("sgr-", want._id) +
                                                                       "' does not exist");
            }
            r = &*it;
        } else {
            auto probe = want;
            probe._direction = c._direction;
            const auto it =
                std::ranges::find_if(g->_rules, [&](const auto& x) { return same_rule(x, probe); });
            if (it == g->_rules.end()) {
                *g = saved;
                return fail("InvalidPermission.NotFound",
                            "The specified rule does not exist in this security group.");
            }
            r = &*it;
        }
        r->_description = want._description;
    }
    // Descriptions are not in the frame: no new policy version.
    return unchanged(v);
}

inline auto network_state_machine::apply_one(const set_interface_groups_command& c)
    -> network_result {
    auto* i = interface_of(c._interface_id, c._account);
    if (i == nullptr) {
        return interface_not_found(c._interface_id);
    }
    auto& v = _vpcs.at(i->_vpc_id);
    if (!i->_enforced) {
        return fail(aws_ec2::codes::unsupported_operation,
                    "The network interface was made before security groups and has none.");
    }
    if (!c._groups && !c._tracking) {
        return unchanged(v);
    }
    const auto saved = *i;
    if (c._groups) {
        auto groups = *c._groups;
        if (auto e = check_interface_groups(*i, groups, c._limits)) {
            return *e;
        }
        i->_groups = std::move(groups);
    }
    if (c._tracking) {
        if (auto e = check_tracking(*c._tracking)) {
            *i = saved;
            return fail(*e);
        }
        i->_tracking = c._tracking;
    }
    if (auto e = policy_refusal(v)) {
        *i = saved;
        return fail(*e);
    }
    if (*i == saved) {
        return unchanged(v);
    }
    return policy_changed(v);
}

// ---- apply: gateways (task 17a) -------------------------------------------------------

inline auto network_state_machine::apply_one(const attach_internet_gateway_command& c)
    -> network_result {
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (c._gateway_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The gateway is missing an ID.");
    }
    if (v->_internet_gateway_id == c._gateway_id) {
        return unchanged(*v, true);  // the retried proposal
    }
    if (v->_internet_gateway_id != 0) {
        return fail("Resource.AlreadyAssociated",
                    "The VPC '" + id_text("vpc-", v->_id) + "' already has internet gateway '" +
                        id_text("igw-", v->_internet_gateway_id) + "' attached.");
    }
    v->_internet_gateway_id = c._gateway_id;
    return config_changed(*v);
}

inline auto network_state_machine::apply_one(const detach_internet_gateway_command& c)
    -> network_result {
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (v->_internet_gateway_id != c._gateway_id || c._gateway_id == 0) {
        return fail("Gateway.NotAttached", "resource " + id_text("igw-", c._gateway_id) +
                                               " is not attached to network " +
                                               id_text("vpc-", v->_id));
    }
    // Routes to it stay and read blackhole; public addresses and NAT
    // gateways (which refuse the detach, Requirement 19.3) come with the
    // edge group.
    v->_internet_gateway_id = 0;
    return config_changed(*v);
}

inline auto network_state_machine::apply_one(const create_egress_gateway_command& c)
    -> network_result {
    if (const auto* g = find(_egress_gateways, c._gateway_id)) {
        return unchanged(_vpcs.at(g->_vpc_id), true);
    }
    auto* v = vpc_of(c._vpc_id, c._account);
    if (v == nullptr) {
        return vpc_not_found(c._vpc_id);
    }
    if (c._gateway_id == 0) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The gateway is missing an ID.");
    }
    // antikythera's VpcConfig carries one egress-only gateway per VPC.
    if (v->_egress_gateway_id != 0) {
        return fail("Resource.AlreadyAssociated",
                    "The VPC '" + id_text("vpc-", v->_id) +
                        "' already has egress-only internet gateway '" +
                        id_text("eigw-", v->_egress_gateway_id) + "'.");
    }
    _egress_gateways.emplace(c._gateway_id,
                             egress_gateway_record{c._gateway_id, v->_id, c._account, c._tags});
    v->_egress_gateway_id = c._gateway_id;
    return config_changed(*v);
}

inline auto network_state_machine::apply_one(const delete_egress_gateway_command& c)
    -> network_result {
    const auto* g = owned(find(_egress_gateways, c._gateway_id), c._account);
    if (g == nullptr) {
        return fail("InvalidEgressOnlyInternetGatewayId.NotFound",
                    "The egress-only internet gateway '" + id_text("eigw-", c._gateway_id) +
                        "' does not exist");
    }
    auto& v = _vpcs.at(g->_vpc_id);
    _egress_gateways.erase(c._gateway_id);
    v._egress_gateway_id = 0;
    return config_changed(v);
}

inline auto network_state_machine::apply_one(const create_nat_gateway_command& c)
    -> network_result {
    if (const auto* n = find(_nat_gateways, c._nat_id)) {
        network_result r = unchanged(_vpcs.at(n->_vpc_id), true);
        const auto& i = _interfaces.at(n->_interface_id);
        r._ipv4 = i._ipv4;
        r._mac = i._mac;
        return r;
    }
    if (c._nat_id == 0 || c._interface._account != c._account) {
        return fail(aws_ec2::codes::invalid_parameter_value, "The NAT gateway is missing an ID.");
    }
    if (const auto* s = subnet_of(c._interface._subnet_id, c._account)) {
        const auto held = std::ranges::count_if(
            _nat_gateways, [&](const auto& kv) { return kv.second._vpc_id == s->_vpc_id; });
        // antikythera's VpcConfig lists at most this many a VPC.
        if (static_cast<std::size_t>(held) >= k_max_vpc_nat_gateways) {
            return fail("NatGatewayLimitExceeded", "The VPC '" + id_text("vpc-", s->_vpc_id) +
                                                       "' has " + std::to_string(held) +
                                                       " NAT gateways, the most it can hold.");
        }
    }
    auto r = apply_one(c._interface);
    if (!r._code.empty() || r._duplicate) {
        return r;
    }
    const auto& i = _interfaces.at(c._interface._interface_id);
    _nat_gateways.emplace(c._nat_id,
                          nat_gateway_entry{c._nat_id, i._vpc_id, i._subnet_id, i._id, c._account});
    auto out = config_changed(_vpcs.at(i._vpc_id));
    out._ipv4 = i._ipv4;
    out._mac = i._mac;
    out._interface_id = i._id;
    return out;
}

inline auto network_state_machine::apply_one(const delete_nat_gateway_command& c)
    -> network_result {
    const auto* n = owned(find(_nat_gateways, c._nat_id), c._account);
    if (n == nullptr) {
        return fail("NatGatewayNotFound",
                    "The NAT gateway '" + id_text("nat-", c._nat_id) + "' does not exist");
    }
    const auto interface_id = n->_interface_id;
    const auto vpc_id = n->_vpc_id;
    _nat_gateways.erase(c._nat_id);
    // Its interface now deletes like any other.
    if (auto r = apply_one(delete_interface_command{c._account, interface_id}); !r._code.empty()) {
        return r;  // cannot happen: the interface is never attached
    }
    return config_changed(_vpcs.at(vpc_id));
}

// ---- snapshots ----------------------------------------------------------------------------

inline auto network_state_machine::get_state() const -> std::vector<std::byte> {
    using namespace network_codec;
    codec::writer w;
    w.u8(k_snapshot_version);
    w.u32(static_cast<std::uint32_t>(_vpcs.size()));
    for (const auto& [_, v] : _vpcs) {
        w.u64(v._id).str(v._account).u32(v._vni).boolean(v._default);
        put_list(w, v._ipv4, [&w](const vpc_ipv4_block& b) {
            w.u64(b._association_id);
            put(w, b._cidr);
        });
        put(w, v._ipv6);
        w.u64(v._main_table_id).u64(v._main_association_id);
        put(w, v._tags);
        w.u64(v._config_version).u64(v._map_version);
        w.u32(static_cast<std::uint32_t>(v._applied.size()));
        for (const auto& [s, ver] : v._applied) {
            w.u64(s).u64(ver);
        }
        w.u32(v._incarnation).u32(v._next_mac);
        w.u32(static_cast<std::uint32_t>(v._free_macs.size()));
        for (const auto m : v._free_macs) {
            w.u64(m);
        }
        w.u32(static_cast<std::uint32_t>(v._holders.size()));
        for (const auto h : v._holders) {
            w.u64(h);
        }
        w.u64(v._policy_version).u64(v._default_group_id);
        w.u64(v._internet_gateway_id);
    }
    w.u32(static_cast<std::uint32_t>(_subnets.size()));
    for (const auto& [_, s] : _subnets) {
        w.u64(s._id).u64(s._vpc_id).str(s._account).str(s._zone);
        put(w, s._cidr);
        put(w, s._ipv6);
        w.boolean(s._assign_ipv6_on_creation).boolean(s._default_for_az);
        put(w, s._tags);
        put_list(w, s._used4, [&w](std::uint64_t x) { w.u64(x); });
        w.u32(s._free4);
        w.u32(static_cast<std::uint32_t>(s._used6.size()));
        for (const auto h : s._used6) {
            w.u64(h);
        }
        w.u64(s._next6);
    }
    w.u32(static_cast<std::uint32_t>(_tables.size()));
    for (const auto& [_, t] : _tables) {
        w.u64(t._id).u64(t._vpc_id).str(t._account).u16(t._number).boolean(t._main);
        put_list(w, t._routes, [&w](const route_record& r) {
            w.u8(r._family);
            put(w, r._prefix);
            w.u8(r._length).u8(static_cast<std::uint8_t>(r._target)).u64(r._interface_id);
            w.u64(r._instance_id).u8(static_cast<std::uint8_t>(r._origin));
        });
        put(w, t._tags);
    }
    w.u32(static_cast<std::uint32_t>(_associations.size()));
    for (const auto& [_, a] : _associations) {
        w.u64(a._id).u64(a._table_id).u64(a._subnet_id);
    }
    w.u32(static_cast<std::uint32_t>(_interfaces.size()));
    for (const auto& [_, i] : _interfaces) {
        w.u64(i._id).u64(i._vpc_id).u64(i._subnet_id).str(i._account).u64(i._mac);
        w.str(i._description).boolean(i._source_dest_check);
        put_list(w, i._ipv4, [&w](std::uint32_t a) { w.u32(a); });
        put_list(w, i._ipv6, [&w](const ipv6_address& a) { put(w, a); });
        w.boolean(i._attachment.has_value());
        if (i._attachment) {
            put(w, *i._attachment);
        }
        put(w, i._tags);
        security_codec::put_ids(w, i._groups);
        security_codec::put(w, i._tracking);
        w.boolean(i._enforced);
    }
    w.u32(static_cast<std::uint32_t>(_groups.size()));
    for (const auto& [_, g] : _groups) {
        w.u64(g._id).u64(g._vpc_id).str(g._account).str(g._name).str(g._description);
        w.boolean(g._default);
        security_codec::put(w, g._rules);
        put(w, g._tags);
    }
    w.u32(static_cast<std::uint32_t>(_egress_gateways.size()));
    for (const auto& [_, g] : _egress_gateways) {
        w.u64(g._id).u64(g._vpc_id).str(g._account);
        put(w, g._tags);
    }
    w.u32(static_cast<std::uint32_t>(_nat_gateways.size()));
    for (const auto& [_, n] : _nat_gateways) {
        w.u64(n._id).u64(n._vpc_id).u64(n._subnet_id).u64(n._interface_id).str(n._account);
    }
    return w.take();
}

inline auto network_state_machine::restore_from_snapshot(const std::vector<std::byte>& data,
                                                         std::uint64_t index) -> void {
    using namespace network_codec;
    codec::reader r(data);
    const auto version = r.u8();
    if (version < 1 || version > k_snapshot_version) {
        throw ec2_codec_error("ec2 codec: unknown network snapshot version");
    }
    std::map<std::uint64_t, vpc_record> vpcs;
    std::map<std::uint64_t, subnet_record> subnets;
    std::map<std::uint64_t, route_table_record> tables;
    std::map<std::uint64_t, route_table_association> associations;
    std::map<std::uint64_t, interface_record> interfaces;
    for (auto n = r.count(32); n > 0; --n) {
        vpc_record v;
        v._id = r.u64();
        v._account = r.str();
        v._vni = r.u32();
        v._default = r.boolean();
        v._ipv4 = get_list<vpc_ipv4_block>(r, 13, [&r] {
            vpc_ipv4_block b;
            b._association_id = r.u64();
            b._cidr = get4(r);
            return b;
        });
        v._ipv6 = get_block6(r);
        v._main_table_id = r.u64();
        v._main_association_id = r.u64();
        v._tags = get_tags(r);
        v._config_version = r.u64();
        v._map_version = r.u64();
        for (auto m = r.count(16); m > 0; --m) {
            const auto s = r.u64();
            v._applied[s] = r.u64();
        }
        if (version >= 2) {
            v._incarnation = r.u32();
            v._next_mac = r.u32();
            for (auto m = r.count(8); m > 0; --m) {
                v._free_macs.push_back(r.u64());
            }
            for (auto m = r.count(8); m > 0; --m) {
                v._holders.insert(r.u64());
            }
        }
        if (version >= 3) {
            v._policy_version = r.u64();
            v._default_group_id = r.u64();
        }
        if (version >= 4) {
            v._internet_gateway_id = r.u64();
        }
        vpcs.emplace(v._id, std::move(v));
    }
    for (auto n = r.count(32); n > 0; --n) {
        subnet_record s;
        s._id = r.u64();
        s._vpc_id = r.u64();
        s._account = r.str();
        s._zone = r.str();
        s._cidr = get4(r);
        s._ipv6 = get_block6(r);
        s._assign_ipv6_on_creation = r.boolean();
        s._default_for_az = r.boolean();
        s._tags = get_tags(r);
        s._used4 = get_list<std::uint64_t>(r, 8, [&r] { return r.u64(); });
        s._free4 = r.u32();
        for (auto m = r.count(8); m > 0; --m) {
            s._used6.insert(r.u64());
        }
        s._next6 = r.u64();
        if (s._cidr._length < k_min_ipv4_length || s._cidr._length > k_max_ipv4_length ||
            s._used4.size() != (s.size4() + 63) / 64) {
            throw ec2_codec_error("ec2 codec: bad subnet pool in network snapshot");
        }
        subnets.emplace(s._id, std::move(s));
    }
    for (auto n = r.count(32); n > 0; --n) {
        route_table_record t;
        t._id = r.u64();
        t._vpc_id = r.u64();
        t._account = r.str();
        t._number = r.u16();
        t._main = r.boolean();
        t._routes = get_list<route_record>(r, 36, [&r] {
            route_record x;
            x._family = r.u8();
            x._prefix = get6(r);
            x._length = r.u8();
            x._target = r.enumeration<route_target>(k_max_route_target);
            x._interface_id = r.u64();
            x._instance_id = r.u64();
            x._origin = r.enumeration<route_origin>(k_max_route_origin);
            return x;
        });
        t._tags = get_tags(r);
        tables.emplace(t._id, std::move(t));
    }
    for (auto n = r.count(24); n > 0; --n) {
        route_table_association a;
        a._id = r.u64();
        a._table_id = r.u64();
        a._subnet_id = r.u64();
        associations.emplace(a._id, a);
    }
    for (auto n = r.count(40); n > 0; --n) {
        interface_record i;
        i._id = r.u64();
        i._vpc_id = r.u64();
        i._subnet_id = r.u64();
        i._account = r.str();
        i._mac = r.u64();
        i._description = r.str();
        i._source_dest_check = r.boolean();
        i._ipv4 = get_list<std::uint32_t>(r, 4, [&r] { return r.u32(); });
        i._ipv6 = get_list<ipv6_address>(r, 16, [&r] { return get6(r); });
        if (r.boolean()) {
            i._attachment = get_attachment(r);
        }
        i._tags = get_tags(r);
        if (version >= 3) {
            i._groups = security_codec::get_ids(r);
            i._tracking = security_codec::get_tracking(r);
            i._enforced = r.boolean();
        }
        interfaces.emplace(i._id, std::move(i));
    }
    std::map<std::uint64_t, security_group_record> groups;
    if (version >= 3) {
        for (auto n = r.count(32); n > 0; --n) {
            security_group_record g;
            g._id = r.u64();
            g._vpc_id = r.u64();
            g._account = r.str();
            g._name = r.str();
            g._description = r.str();
            g._default = r.boolean();
            g._rules = security_codec::get_rules(r);
            g._tags = get_tags(r);
            groups.emplace(g._id, std::move(g));
        }
    }
    std::map<std::uint64_t, egress_gateway_record> egress;
    if (version >= 4) {
        for (auto n = r.count(24); n > 0; --n) {
            egress_gateway_record g;
            g._id = r.u64();
            g._vpc_id = r.u64();
            g._account = r.str();
            g._tags = get_tags(r);
            egress.emplace(g._id, std::move(g));
        }
    }
    std::map<std::uint64_t, nat_gateway_entry> nats;
    if (version >= 5) {
        for (auto n = r.count(36); n > 0; --n) {
            nat_gateway_entry e;
            e._id = r.u64();
            e._vpc_id = r.u64();
            e._subnet_id = r.u64();
            e._interface_id = r.u64();
            e._account = r.str();
            nats.emplace(e._id, std::move(e));
        }
    }
    r.expect_end("network snapshot");
    for (const auto& [_, e] : nats) {
        const auto i = interfaces.find(e._interface_id);
        if (i == interfaces.end() || i->second._vpc_id != e._vpc_id) {
            throw ec2_codec_error("ec2 codec: a network snapshot NAT gateway is misplaced");
        }
    }
    for (const auto& [id, g] : egress) {
        const auto v = vpcs.find(g._vpc_id);
        if (v == vpcs.end() || v->second._egress_gateway_id != 0) {
            throw ec2_codec_error("ec2 codec: a network snapshot egress gateway is misplaced");
        }
        v->second._egress_gateway_id = id;
    }
    for (const auto& [id, g] : groups) {
        const auto v = vpcs.find(g._vpc_id);
        if (v == vpcs.end()) {
            throw ec2_codec_error("ec2 codec: a network snapshot record names no VPC");
        }
        v->second._groups.insert(id);
    }
    for (const auto& [_, i] : interfaces) {
        for (const auto g : i._groups) {
            if (!groups.contains(g)) {
                throw ec2_codec_error("ec2 codec: a network snapshot interface names no group");
            }
        }
    }
    // The per-VPC sets are derived, so a snapshot cannot disagree with itself.
    for (const auto& [id, s] : subnets) {
        const auto v = vpcs.find(s._vpc_id);
        if (v == vpcs.end()) {
            throw ec2_codec_error("ec2 codec: a network snapshot record names no VPC");
        }
        v->second._subnets.insert(id);
    }
    for (const auto& [id, t] : tables) {
        const auto v = vpcs.find(t._vpc_id);
        if (v == vpcs.end()) {
            throw ec2_codec_error("ec2 codec: a network snapshot record names no VPC");
        }
        v->second._tables.insert(id);
    }
    for (const auto& [id, i] : interfaces) {
        const auto v = vpcs.find(i._vpc_id);
        if (v == vpcs.end()) {
            throw ec2_codec_error("ec2 codec: a network snapshot record names no VPC");
        }
        v->second._interfaces.insert(id);
        v->second._macs.insert(i._mac);
    }
    _vpcs = std::move(vpcs);
    _subnets = std::move(subnets);
    _tables = std::move(tables);
    _associations = std::move(associations);
    _interfaces = std::move(interfaces);
    _groups = std::move(groups);
    _egress_gateways = std::move(egress);
    _nat_gateways = std::move(nats);
    _last_applied = index;
}

}  // namespace kythira::ec2
