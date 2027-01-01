// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The VPC, subnet, route-table and network-interface operations through
// the front end (`.kiro/specs/ec2-compatible-api/` task 10, Requirements
// 11.1-11.8 and 11.13): the default VPC made on first use, creates and
// deletes with EC2's errors, describes with filters and paging, routes and
// their blackhole state, interface addresses, and ClientToken retries.

#define BOOST_TEST_MODULE ec2_vpc_service_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>

#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

namespace {

auto sealer() -> std::shared_ptr<const kythira::aws_query::marker_sealer> {
    static const std::array<unsigned char, 32> key{1, 2, 3};
    return std::make_shared<const kythira::aws_query::marker_sealer>(key);
}

auto element(const std::string& xml, std::string_view tag, std::size_t from = 0) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open, from);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find(close, a);
    if (b == std::string::npos) {
        return {};
    }
    return xml.substr(a + open.size(), b - a - open.size());
}

auto count(const std::string& xml, std::string_view needle) -> std::size_t {
    std::size_t n = 0;
    for (auto at = xml.find(needle); at != std::string::npos; at = xml.find(needle, at + 1)) {
        ++n;
    }
    return n;
}

struct allow_all {
    az::principal_context who;
    allow_all() {
        who.account = "111122223333";
        who.arn = "arn:aws:iam::111122223333:user/alice";
    }
    auto authenticate(const sv4::request&, const sv4::service_rules&) -> az::authn_result {
        return who;
    }
    auto authorize(const az::principal_context&, const az::authz_request&) -> az::authz_decision {
        az::authz_decision d;
        d.allowed = true;
        return d;
    }
};

struct fixture {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::local_network_store store;
    ec2::vpc_service svc{
        store,
        ec2::region_config{
            "us-east-1",
            "ec2.us-east-1.amazonaws.com",
            {{"us-east-1a", "use1-az1"}, {"us-east-1b", "use1-az2"}, {"us-east-1c", "use1-az3"}}},
        sealer()};

    fixture() { svc.register_with(fe); }

    auto call(std::string body) -> ec2::front_end_response {
        ec2::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = std::move(body) + "&Version=2016-11-15";
        r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
        return fe.handle(r);
    }

    /// The call's body, which must succeed.
    auto ok(std::string body) -> std::string {
        const auto r = call(std::move(body));
        BOOST_TEST_INFO(r._body);
        BOOST_TEST(r._status == 200U);
        return r._body;
    }

    /// The error code of a call that must fail.
    auto code(std::string body) -> std::string {
        const auto r = call(std::move(body));
        BOOST_TEST_INFO(r._body);
        BOOST_TEST(r._status != 200U);
        return element(r._body, "Code");
    }

    auto make_vpc(std::string_view cidr, std::string extra = {}) -> std::string {
        return element(ok("Action=CreateVpc&CidrBlock=" + std::string(cidr) + extra), "vpcId");
    }

    auto make_subnet(std::string_view vpc, std::string_view cidr, std::string extra = {})
        -> std::string {
        return element(ok("Action=CreateSubnet&VpcId=" + std::string(vpc) +
                          "&CidrBlock=" + std::string(cidr) + extra),
                       "subnetId");
    }
};

}  // namespace

BOOST_FIXTURE_TEST_CASE(default_vpc_appears_on_first_use, fixture) {
    const auto vpcs = ok("Action=DescribeVpcs");
    BOOST_TEST(count(vpcs, "<vpcId>") == 1U);
    BOOST_TEST(element(vpcs, "cidrBlock") == "172.31.0.0/16");
    BOOST_TEST(element(vpcs, "isDefault") == "true");
    const auto subnets =
        ok("Action=DescribeSubnets&Filter.1.Name=default-for-az&Filter.1.Value.1=true");
    BOOST_TEST(count(subnets, "<subnetId>") == 3U);
    BOOST_TEST(subnets.find("<cidrBlock>172.31.16.0/20</cidrBlock>") != std::string::npos);
    BOOST_TEST(subnets.find("<availabilityZoneId>use1-az3</availabilityZoneId>") !=
               std::string::npos);
    // 4096 addresses, five reserved.
    BOOST_TEST(element(subnets, "availableIpAddressCount") == "4091");
    // A second call finds the same VPC, not another.
    BOOST_TEST(count(ok("Action=DescribeVpcs"), "<vpcId>") == 1U);
    BOOST_TEST(code("Action=CreateDefaultVpc") == "DefaultVpcAlreadyExists");
    BOOST_TEST(code("Action=CreateDefaultSubnet&AvailabilityZone=us-east-1a") ==
               "DefaultSubnetAlreadyExistsInAvailabilityZone");
}

BOOST_FIXTURE_TEST_CASE(deleted_default_vpc_stays_deleted_until_recreated, fixture) {
    const auto id = element(ok("Action=DescribeVpcs"), "vpcId");
    const auto subnets = ok("Action=DescribeSubnets");
    BOOST_TEST(code("Action=DeleteVpc&VpcId=" + id) == "DependencyViolation");
    for (std::size_t at = subnets.find("<subnetId>"); at != std::string::npos;
         at = subnets.find("<subnetId>", at + 1)) {
        ok("Action=DeleteSubnet&SubnetId=" + element(subnets, "subnetId", at));
    }
    ok("Action=DeleteVpc&VpcId=" + id);
    BOOST_TEST(count(ok("Action=DescribeVpcs"), "<vpcId>") == 0U);
    BOOST_TEST(code("Action=CreateDefaultSubnet&AvailabilityZone=us-east-1a") ==
               "DefaultVpcDoesNotExist");
    const auto made = ok("Action=CreateDefaultVpc");
    BOOST_TEST(element(made, "isDefault") == "true");
    BOOST_TEST(element(made, "vpcId") != id);
    BOOST_TEST(count(ok("Action=DescribeSubnets"), "<subnetId>") == 3U);
}

BOOST_FIXTURE_TEST_CASE(vpc_blocks_and_ipv6, fixture) {
    const auto body =
        ok("Action=CreateVpc&CidrBlock=10.0.0.0/16&AmazonProvidedIpv6CidrBlock=true"
           "&TagSpecification.1.ResourceType=vpc&TagSpecification.1.Tag.1.Key=Name"
           "&TagSpecification.1.Tag.1.Value=prod");
    const auto id = element(body, "vpcId");
    BOOST_TEST(id.starts_with("vpc-"));
    BOOST_TEST(element(body, "isDefault") == "false");
    const auto six = element(body, "ipv6CidrBlock");
    BOOST_TEST(six.starts_with("fd4b:5900:"));
    BOOST_TEST(six.ends_with("/56"));
    BOOST_TEST(code("Action=CreateVpc&CidrBlock=10.0.0.0/8") == "InvalidVpc.Range");
    BOOST_TEST(code("Action=CreateVpc&CidrBlock=banana") == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateVpc&CidrBlock=10.0.0.0/16&InstanceTenancy=dedicated") ==
               "UnsupportedOperation");

    const auto added = ok("Action=AssociateVpcCidrBlock&VpcId=" + id + "&CidrBlock=10.1.0.0/16");
    const auto assoc = element(added, "associationId");
    BOOST_TEST(assoc.starts_with("vpc-cidr-assoc-"));
    const auto described = ok("Action=DescribeVpcs&VpcId.1=" + id);
    BOOST_TEST(count(described, "<cidrBlock>") == 3U);  // primary twice (field + set) + 10.1
    BOOST_TEST(element(described, "value") == "prod");
    BOOST_TEST(count(ok("Action=DescribeVpcs&Filter.1.Name=tag:Name&Filter.1.Value.1=prod"),
                     "<vpcId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeVpcs&Filter.1.Name=cidr-block-association.cidr-block"
                        "&Filter.1.Value.1=10.1.*"),
                     "<vpcId>") == 1U);
    ok("Action=DisassociateVpcCidrBlock&AssociationId=" + assoc);
    BOOST_TEST(count(ok("Action=DescribeVpcs&VpcId.1=" + id), "<cidrBlock>") == 2U);
    BOOST_TEST(code("Action=DescribeVpcs&VpcId.1=vpc-0123456789abcdef0") ==
               "InvalidVpcID.NotFound");
    BOOST_TEST(code("Action=DescribeVpcs&VpcId.1=vpc-zz") == "InvalidVpcID.Malformed");
    BOOST_TEST(code("Action=DescribeVpcs&Filter.1.Name=bogus&Filter.1.Value.1=x") ==
               "InvalidParameterValue");
}

BOOST_FIXTURE_TEST_CASE(subnets_check_ranges_and_dependencies, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16", "&AmazonProvidedIpv6CidrBlock=true");
    const auto a = make_subnet(vpc, "10.0.1.0/24", "&AvailabilityZone=us-east-1b");
    BOOST_TEST(a.starts_with("subnet-"));
    const auto d = ok("Action=DescribeSubnets&SubnetId.1=" + a);
    BOOST_TEST(element(d, "availabilityZone") == "us-east-1b");
    BOOST_TEST(element(d, "availableIpAddressCount") == "251");
    BOOST_TEST(element(d, "defaultForAz") == "false");
    BOOST_TEST(code("Action=CreateSubnet&VpcId=" + vpc + "&CidrBlock=10.0.1.128/25") ==
               "InvalidSubnet.Conflict");
    BOOST_TEST(code("Action=CreateSubnet&VpcId=" + vpc + "&CidrBlock=10.9.0.0/24") ==
               "InvalidSubnet.Range");
    BOOST_TEST(code("Action=CreateSubnet&VpcId=" + vpc +
                    "&CidrBlock=10.0.2.0/24&AvailabilityZone=us-west-2a") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateSubnet&VpcId=vpc-0123456789abcdef0&CidrBlock=10.0.2.0/24") ==
               "InvalidVpcID.NotFound");

    // IPv6: a /64 out of the VPC's /56.
    const auto vpc_six = element(ok("Action=DescribeVpcs&VpcId.1=" + vpc), "ipv6CidrBlock");
    const auto base = vpc_six.substr(0, vpc_six.find("::"));
    const auto six =
        ok("Action=AssociateSubnetCidrBlock&SubnetId=" + a + "&Ipv6CidrBlock=" + base + "::/64");
    const auto six_assoc = element(six, "associationId");
    BOOST_TEST(six_assoc.starts_with("subnet-cidr-assoc-"));
    ok("Action=ModifySubnetAttribute&SubnetId=" + a + "&AssignIpv6AddressOnCreation.Value=true");
    BOOST_TEST(element(ok("Action=DescribeSubnets&SubnetId.1=" + a),
                       "assignIpv6AddressOnCreation") == "true");
    BOOST_TEST(code("Action=ModifySubnetAttribute&SubnetId=" + a +
                    "&MapPublicIpOnLaunch.Value=true") == "UnsupportedOperation");

    const auto nic =
        element(ok("Action=CreateNetworkInterface&SubnetId=" + a), "networkInterfaceId");
    BOOST_TEST(code("Action=DeleteSubnet&SubnetId=" + a) == "DependencyViolation");
    ok("Action=DeleteNetworkInterface&NetworkInterfaceId=" + nic);
    ok("Action=DisassociateSubnetCidrBlock&AssociationId=" + six_assoc);
    ok("Action=DeleteSubnet&SubnetId=" + a);
    BOOST_TEST(code("Action=DeleteSubnet&SubnetId=" + a) == "InvalidSubnetID.NotFound");
    ok("Action=DeleteVpc&VpcId=" + vpc);
}

BOOST_FIXTURE_TEST_CASE(route_tables_routes_and_associations, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto a = make_subnet(vpc, "10.0.1.0/24");
    const auto main = ok("Action=DescribeRouteTables&Filter.1.Name=vpc-id&Filter.1.Value.1=" + vpc +
                         "&Filter.2.Name=association.main&Filter.2.Value.1=true");
    BOOST_TEST(count(main, "<routeTableId>") == 2U);  // the table's and its association's
    BOOST_TEST(element(main, "gatewayId") == "local");
    BOOST_TEST(element(main, "destinationCidrBlock") == "10.0.0.0/16");
    const auto main_assoc = element(main, "routeTableAssociationId");

    const auto made = ok("Action=CreateRouteTable&VpcId=" + vpc);
    const auto rt = element(made, "routeTableId");
    BOOST_TEST(rt.starts_with("rtb-"));
    const auto assoc = element(
        ok("Action=AssociateRouteTable&RouteTableId=" + rt + "&SubnetId=" + a), "associationId");
    BOOST_TEST(assoc.starts_with("rtbassoc-"));
    BOOST_TEST(code("Action=AssociateRouteTable&RouteTableId=" + rt + "&SubnetId=" + a) ==
               "Resource.AlreadyAssociated");
    BOOST_TEST(count(ok("Action=DescribeRouteTables&Filter.1.Name=association.subnet-id"
                        "&Filter.1.Value.1=" +
                        a),
                     "<routeTableId>") >= 1U);

    const auto nic =
        element(ok("Action=CreateNetworkInterface&SubnetId=" + a), "networkInterfaceId");
    ok("Action=CreateRoute&RouteTableId=" + rt +
       "&DestinationCidrBlock=0.0.0.0/0&NetworkInterfaceId=" + nic);
    const auto other =
        element(ok("Action=CreateNetworkInterface&SubnetId=" + a), "networkInterfaceId");
    BOOST_TEST(code("Action=CreateRoute&RouteTableId=" + rt +
                    "&DestinationCidrBlock=0.0.0.0/0&NetworkInterfaceId=" + other) ==
               "RouteAlreadyExists");
    BOOST_TEST(code("Action=CreateRoute&RouteTableId=" + rt +
                    "&DestinationCidrBlock=0.0.0.0/0&GatewayId=igw-0123456789abcdef0") ==
               "InvalidInternetGatewayID.NotFound");
    BOOST_TEST(code("Action=CreateRoute&RouteTableId=" + rt +
                    "&DestinationCidrBlock=0.0.0.0/0&NatGatewayId=nat-0123456789abcdef0") ==
               "InvalidNatGatewayID.NotFound");
    // Not attached: a blackhole until task 13 attaches it.
    const auto routes = ok("Action=DescribeRouteTables&RouteTableId.1=" + rt);
    BOOST_TEST(routes.find("<state>blackhole</state>") != std::string::npos);
    BOOST_TEST(routes.find("<origin>CreateRoute</origin>") != std::string::npos);
    BOOST_TEST(count(ok("Action=DescribeRouteTables&Filter.1.Name=route.state"
                        "&Filter.1.Value.1=blackhole"),
                     "<routeTableId>") >= 1U);
    ok("Action=ReplaceRoute&RouteTableId=" + rt +
       "&DestinationCidrBlock=0.0.0.0/0&NetworkInterfaceId=" + other);
    BOOST_TEST(element(ok("Action=DescribeRouteTables&RouteTableId.1=" + rt),
                       "networkInterfaceId") == other);
    ok("Action=DeleteRoute&RouteTableId=" + rt + "&DestinationCidrBlock=0.0.0.0/0");
    BOOST_TEST(code("Action=DeleteRoute&RouteTableId=" + rt + "&DestinationCidrBlock=0.0.0.0/0") ==
               "InvalidRoute.NotFound");

    BOOST_TEST(code("Action=DeleteRouteTable&RouteTableId=" + rt) == "DependencyViolation");
    const auto replaced = ok("Action=ReplaceRouteTableAssociation&AssociationId=" + main_assoc +
                             "&RouteTableId=" + rt);
    BOOST_TEST(element(replaced, "newAssociationId").starts_with("rtbassoc-"));
    BOOST_TEST(element(ok("Action=DescribeRouteTables&RouteTableId.1=" + rt), "main") == "true");
    ok("Action=DisassociateRouteTable&AssociationId=" + assoc);
}

BOOST_FIXTURE_TEST_CASE(interfaces_get_addresses, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto a = make_subnet(vpc, "10.0.1.0/28");  // 16 addresses, 11 usable
    const auto first = ok("Action=CreateNetworkInterface&SubnetId=" + a +
                          "&Description=web&SecondaryPrivateIpAddressCount=2");
    const auto nic = element(first, "networkInterfaceId");
    BOOST_TEST(nic.starts_with("eni-"));
    BOOST_TEST(element(first, "privateIpAddress") == "10.0.1.4");
    BOOST_TEST(count(first, "<primary>") == 3U);
    BOOST_TEST(element(first, "macAddress").starts_with("02:"));
    BOOST_TEST(element(first, "status") == "available");
    BOOST_TEST(element(first, "privateDnsName") == "ip-10-0-1-4.ec2.internal");
    BOOST_TEST(code("Action=CreateNetworkInterface&SubnetId=" + a + "&PrivateIpAddress=10.0.1.5") ==
               "InvalidIPAddress.InUse");
    const auto fixed =
        ok("Action=CreateNetworkInterface&SubnetId=" + a + "&PrivateIpAddress=10.0.1.14");
    BOOST_TEST(element(fixed, "privateIpAddress") == "10.0.1.14");
    BOOST_TEST(code("Action=CreateNetworkInterface&SubnetId=" + a +
                    "&SecondaryPrivateIpAddressCount=8") == "InsufficientFreeAddressesInSubnet");
    BOOST_TEST(code("Action=CreateNetworkInterface&SubnetId=" + a +
                    "&SecurityGroupId.1=sg-0123456789abcdef0") == "InvalidGroup.NotFound");
    BOOST_TEST(element(ok("Action=DescribeSubnets&SubnetId.1=" + a), "availableIpAddressCount") ==
               "7");
    const auto listed =
        ok("Action=DescribeNetworkInterfaces&Filter.1.Name=description"
           "&Filter.1.Value.1=web");
    BOOST_TEST(count(listed, "<networkInterfaceId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeNetworkInterfaces&Filter.1.Name="
                        "addresses.private-ip-address&Filter.1.Value.1=10.0.1.14"),
                     "<networkInterfaceId>") == 1U);
    ok("Action=DeleteNetworkInterface&NetworkInterfaceId=" + nic);
    BOOST_TEST(code("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1=" + nic) ==
               "InvalidNetworkInterfaceID.NotFound");
}

BOOST_FIXTURE_TEST_CASE(client_token_retries_get_the_first_answer, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto a = make_subnet(vpc, "10.0.1.0/24");
    const auto first = ok("Action=CreateNetworkInterface&SubnetId=" + a + "&ClientToken=t1");
    const auto again = ok("Action=CreateNetworkInterface&SubnetId=" + a + "&ClientToken=t1");
    BOOST_TEST(element(first, "networkInterfaceId") == element(again, "networkInterfaceId"));
    BOOST_TEST(element(first, "clientToken") == "t1");
    BOOST_TEST(count(ok("Action=DescribeNetworkInterfaces"), "<networkInterfaceId>") == 1U);
    BOOST_TEST(code("Action=CreateNetworkInterface&SubnetId=" + a +
                    "&Description=other&ClientToken=t1") == "IdempotentParameterMismatch");
    const auto t1 = ok("Action=CreateRouteTable&VpcId=" + vpc + "&ClientToken=r1");
    const auto t2 = ok("Action=CreateRouteTable&VpcId=" + vpc + "&ClientToken=r1");
    BOOST_TEST(element(t1, "routeTableId") == element(t2, "routeTableId"));
}

BOOST_FIXTURE_TEST_CASE(describes_page_and_stay_in_the_account, fixture) {
    for (int i = 0; i < 7; ++i) {
        make_vpc("10." + std::to_string(i) + ".0.0/16");
    }
    std::string token;
    std::size_t seen = 0;
    for (int pages = 0; pages < 10; ++pages) {
        const auto body = ok("Action=DescribeVpcs&MaxResults=5" +
                             (token.empty() ? std::string() : "&NextToken=" + token));
        seen += count(body, "<vpcId>");
        token = element(body, "nextToken");
        if (token.empty()) {
            break;
        }
    }
    BOOST_TEST(seen == 8U);  // seven and the default
    BOOST_TEST(code("Action=DescribeVpcs&MaxResults=4") == "InvalidParameterValue");

    // Another account sees only its own default.
    auth.who.account = "444455556666";
    BOOST_TEST(count(ok("Action=DescribeVpcs"), "<vpcId>") == 1U);
}
