// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_ids.hpp
/// @brief EC2 resource IDs rendered from and parsed back to the catalog's
///        64-bit IDs through antikythera's `proto::ec2_id`
///        (`.kiro/specs/ec2-compatible-api/` task 4, design "Identifiers",
///        Requirement 4.1).
///
/// The EC2 form is the kind's prefix, `0`, then the ID as 16 lower-case hex
/// digits: EC2's 17-digit shape, and the same text antikythera renders for
/// the IDs it carries (`proto/ec2_id.hpp`, one definition for both
/// repositories). A handler names a resource with `render_id` and reads a
/// caller's ID with `parse_id`; an ID with the wrong prefix or shape is not
/// one this region could have issued, which the handlers answer with the
/// kind's `InvalidXxxID.Malformed` error.

#include <kythira/ec2/ec2_catalog.hpp>

#include "proto/ec2_id.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace kythira::ec2 {

/// The EC2 form of `id` for a resource of kind `k`, e.g. `vol-0000000000000001a`.
[[nodiscard]] inline auto render_id(id_kind k, std::uint64_t id) -> std::string {
    return ak::proto::ec2_id(id_prefix(k), id);
}

/// The 64-bit ID `text` names, if it is the EC2 form of an ID of kind `k`.
[[nodiscard]] inline auto parse_id(id_kind k, std::string_view text)
    -> std::optional<std::uint64_t> {
    return ak::proto::parse_ec2_id(id_prefix(k), text);
}

/// The `InvalidXxxID.Malformed` code EC2 answers for a malformed ID of kind
/// `k`, for the kinds that have one (empty otherwise: the caller answers
/// `InvalidParameterValue`).
[[nodiscard]] constexpr auto malformed_id_code(id_kind k) -> std::string_view {
    switch (k) {
        case id_kind::instance:
            return "InvalidInstanceID.Malformed";
        case id_kind::volume:
            return "InvalidVolumeID.Malformed";
        case id_kind::snapshot:
            return "InvalidSnapshotID.Malformed";
        case id_kind::image:
            return "InvalidAMIID.Malformed";
        case id_kind::vpc:
            return "InvalidVpcID.Malformed";
        case id_kind::subnet:
            return "InvalidSubnetID.Malformed";
        case id_kind::route_table:
            return "InvalidRouteTableID.Malformed";
        case id_kind::network_interface:
            return "InvalidNetworkInterfaceID.Malformed";
        case id_kind::security_group:
            return "InvalidGroupId.Malformed";
        case id_kind::security_group_rule:
            return "InvalidSecurityGroupRuleId.Malformed";
        case id_kind::internet_gateway:
            return "InvalidInternetGatewayId.Malformed";
        case id_kind::egress_only_internet_gateway:
            return "InvalidEgressOnlyInternetGatewayId.Malformed";
        case id_kind::nat_gateway:
            return "NatGatewayMalformed";
        case id_kind::route_table_association:
        case id_kind::vpc_cidr_association:
        case id_kind::subnet_cidr_association:
        case id_kind::network_interface_attachment:
        case id_kind::address_allocation:   // EC2 lists no Malformed code for
        case id_kind::address_association:  // these two
            return {};
    }
    return {};
}

}  // namespace kythira::ec2
