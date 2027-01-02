// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_empty_describes.hpp
/// @brief The read-only calls of refused features, answered with empty
///        lists (`.kiro/specs/ec2-compatible-api/` task 13, Requirement
///        14.2).
///
/// Transit gateways, Spot capacity, dedicated hosts and placement groups
/// have no backing (Requirement 14.1): every call that would make or
/// change one answers UnsupportedOperation. Their describes and reads
/// answer as EC2 does for an account that has none, so tools that list
/// before they act (Terraform's data sources, the console, inventory
/// scripts) keep working. Each answer is the operation's list elements
/// from the pinned model, empty; a call that lacks a parameter the model
/// requires is still refused with MissingParameter, as EC2 would.
///
/// `DescribeSpotDatafeedSubscription` has no list: EC2 answers an account
/// without a subscription with `InvalidSpotDatafeed.NotFound`, so that is
/// what it answers here.
///
/// Elastic IPs, security groups and internet, egress-only and NAT gateways
/// are served by their own services (task 17a and 17b), so they are not
/// in this table.

#include <kythira/ec2/ec2_actions.hpp>
#include <kythira/ec2/ec2_front_end.hpp>

#include <raft/aws_ec2_protocol.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace kythira::ec2 {

struct empty_describe {
    std::string_view _operation;
    std::vector<std::string_view> _lists;     ///< the answer's list elements
    std::vector<std::string_view> _required;  ///< parameters the model requires
};

/// From the pinned model's output shapes (`model/service-2.json`):
/// `ec2_empty_describes_test` checks every row against it.
[[nodiscard]] inline auto empty_describes() -> const std::vector<empty_describe>& {
    static const std::vector<empty_describe> table = {
        // Dedicated hosts.
        {"DescribeHostReservationOfferings", {"offeringSet"}, {}},
        {"DescribeHostReservations", {"hostReservationSet"}, {}},
        {"DescribeHosts", {"hostSet"}, {}},
        {"DescribeMacHosts", {"macHostSet"}, {}},
        {"GetHostReservationPurchasePreview", {"purchase"}, {"HostIdSet", "OfferingId"}},
        // Placement groups.
        {"DescribePlacementGroups", {"placementGroupSet"}, {}},
        // Spot.
        {"DescribeSpotFleetInstances", {"activeInstanceSet"}, {"SpotFleetRequestId"}},
        {"DescribeSpotFleetRequestHistory",
         {"historyRecordSet"},
         {"SpotFleetRequestId", "StartTime"}},
        {"DescribeSpotFleetRequests", {"spotFleetRequestConfigSet"}, {}},
        {"DescribeSpotInstanceRequests", {"spotInstanceRequestSet"}, {}},
        {"DescribeSpotPriceHistory", {"spotPriceHistorySet"}, {}},
        {"GetSpotPlacementScores", {"spotPlacementScoreSet"}, {"TargetCapacity"}},
        // Transit gateways.
        {"DescribeTransitGatewayAttachments", {"transitGatewayAttachments"}, {}},
        {"DescribeTransitGatewayConnectPeers", {"transitGatewayConnectPeerSet"}, {}},
        {"DescribeTransitGatewayConnects", {"transitGatewayConnectSet"}, {}},
        {"DescribeTransitGatewayMeteringPolicies", {"transitGatewayMeteringPolicies"}, {}},
        {"DescribeTransitGatewayMulticastDomains", {"transitGatewayMulticastDomains"}, {}},
        {"DescribeTransitGatewayPeeringAttachments", {"transitGatewayPeeringAttachments"}, {}},
        {"DescribeTransitGatewayPolicyTables", {"transitGatewayPolicyTables"}, {}},
        {"DescribeTransitGatewayRouteTableAnnouncements",
         {"transitGatewayRouteTableAnnouncements"},
         {}},
        {"DescribeTransitGatewayRouteTables", {"transitGatewayRouteTables"}, {}},
        {"DescribeTransitGatewayVpcAttachments", {"transitGatewayVpcAttachments"}, {}},
        {"DescribeTransitGateways", {"transitGatewaySet"}, {}},
        {"GetTransitGatewayAttachmentNatConfiguration",
         {"natGatewayRuleSet"},
         {"TransitGatewayAttachmentId"}},
        {"GetTransitGatewayAttachmentPropagations",
         {"transitGatewayAttachmentPropagations"},
         {"TransitGatewayAttachmentId"}},
        {"GetTransitGatewayMeteringPolicyEntries",
         {"transitGatewayMeteringPolicyEntries"},
         {"TransitGatewayMeteringPolicyId"}},
        {"GetTransitGatewayMulticastDomainAssociations",
         {"multicastDomainAssociations"},
         {"TransitGatewayMulticastDomainId"}},
        {"GetTransitGatewayPolicyTableAssociations",
         {"associations"},
         {"TransitGatewayPolicyTableId"}},
        {"GetTransitGatewayPolicyTableEntries",
         {"transitGatewayPolicyTableEntries"},
         {"TransitGatewayPolicyTableId"}},
        {"GetTransitGatewayPrefixListReferences",
         {"transitGatewayPrefixListReferenceSet"},
         {"TransitGatewayRouteTableId"}},
        {"GetTransitGatewayRouteTableAssociations",
         {"associations"},
         {"TransitGatewayRouteTableId"}},
        {"GetTransitGatewayRouteTablePropagations",
         {"transitGatewayRouteTablePropagations"},
         {"TransitGatewayRouteTableId"}},
    };
    return table;
}

namespace empty_detail {

/// Whether `p` has parameter `name`, as a value or as a list or
/// structure (`Name.1`, `Name.Key`).
[[nodiscard]] inline auto has(const aws_ec2::params& p, std::string_view name) -> bool {
    const std::string n(name);
    return p.get(n).has_value() || !p.sub(n).empty();
}

}  // namespace empty_detail

/// Registers every row of `empty_describes()` and
/// `DescribeSpotDatafeedSubscription`.
class empty_describe_service {
public:
    template<class FrontEnd> void register_with(FrontEnd& fe) {
        for (const auto& row : empty_describes()) {
            const auto* r = &row;
            fe.on(std::string(row._operation),
                  {[r](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                       return plan(*r);
                   },
                   [r](call_context&, const aws_ec2::params& p) -> aws_ec2::result<std::string> {
                       return answer(*r, p);
                   }});
        }
        fe.on("DescribeSpotDatafeedSubscription",
              {[](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                   return authz_plan{};
               },
               [](call_context&, const aws_ec2::params&) -> aws_ec2::result<std::string> {
                   return aws_ec2::make_error(
                       "InvalidSpotDatafeed.NotFound",
                       "The Spot Instance data feed subscription does not exist.");
               }});
    }

    /// The operation's own action on `*` of its first resource type
    /// (EC2 checks a resource-level describe against the resource type,
    /// and none of them exists here to name).
    [[nodiscard]] static auto plan(const empty_describe& row) -> authz_plan {
        authz_plan out;
        const auto* a = find_action(row._operation);
        if (a != nullptr && a->_resources_n != 0) {
            const auto type = k_resource_types.at(k_action_resources.at(a->_resources_at));
            out.on(std::string(type._name), "*");
        }
        return out;
    }

    [[nodiscard]] static auto answer(const empty_describe& row, const aws_ec2::params& p)
        -> aws_ec2::result<std::string> {
        for (const auto name : row._required) {
            if (!empty_detail::has(p, name)) {
                return aws_ec2::make_error(
                    aws_ec2::codes::missing_parameter,
                    "The request must contain the parameter " + std::string(name));
            }
        }
        std::string out;
        for (const auto list : row._lists) {
            out += "<" + std::string(list) + "/>";
        }
        return out;
    }
};

}  // namespace kythira::ec2
