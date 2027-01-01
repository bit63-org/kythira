// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The internet and egress-only gateway operations through the front end
// (`.kiro/specs/ec2-compatible-api/` task 17a, Requirements 19.3 and
// 19.4): gateways made, attached, detached and deleted with EC2's errors,
// routes to them that go blackhole and come back, the account's quota,
// describes with filters, and ClientToken retries. Elastic IPs
// (Requirements 19.1, 19.3 and 19.5): allocated from the region's pool,
// associated only in a VPC with an internet gateway, moved with
// AllowReassociation, freed when their interface goes.

#define BOOST_TEST_MODULE ec2_gateway_service_test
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
        sealer(), config()};

    static auto config() -> ec2::vpc_service_config {
        ec2::vpc_service_config c;
        c._gateways._accounts.emplace("444455556666", 1);      // one internet gateway
        c._gateways._public_ipv4_pools = {"198.51.100.0/30"};  // two usable addresses
        return c;
    }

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

    auto make_igw() -> std::string {
        return element(ok("Action=CreateInternetGateway"), "internetGatewayId");
    }

    auto main_table(std::string_view vpc) -> std::string {
        return element(
            ok("Action=DescribeRouteTables&Filter.1.Name=vpc-id&Filter.1.Value.1=" +
               std::string(vpc) + "&Filter.2.Name=association.main&Filter.2.Value.1=true"),
            "routeTableId");
    }

    auto route_state(std::string_view table, std::string_view destination_tag,
                     std::string_view destination) -> std::string {
        const auto xml = ok("Action=DescribeRouteTables&RouteTableId.1=" + std::string(table));
        const auto at =
            xml.find("<" + std::string(destination_tag) + ">" + std::string(destination) + "<");
        BOOST_REQUIRE(at != std::string::npos);
        return element(xml, "state", at);
    }
};

}  // namespace

BOOST_FIXTURE_TEST_CASE(internet_gateways_attach_route_and_detach, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto made =
        ok("Action=CreateInternetGateway&TagSpecification.1.ResourceType="
           "internet-gateway&TagSpecification.1.Tag.1.Key=team"
           "&TagSpecification.1.Tag.1.Value=a");
    const auto igw = element(made, "internetGatewayId");
    BOOST_TEST(igw.starts_with("igw-"));
    BOOST_TEST(element(made, "attachmentSet").empty());
    BOOST_TEST(element(made, "key") == "team");
    // A route to a gateway the VPC does not have is refused.
    const auto table = main_table(vpc);
    BOOST_TEST(code("Action=CreateRoute&RouteTableId=" + table +
                    "&DestinationCidrBlock=0.0.0.0/0&GatewayId=" + igw) == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateRoute&RouteTableId=" + table +
                    "&DestinationCidrBlock=0.0.0.0/0&GatewayId=igw-0123456789abcdef0") ==
               "InvalidInternetGatewayID.NotFound");
    ok("Action=AttachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + vpc);
    // Attaching again, elsewhere, or a second gateway here, is refused.
    const auto other = make_vpc("10.1.0.0/16");
    BOOST_TEST(code("Action=AttachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + other) ==
               "Resource.AlreadyAssociated");
    const auto second = make_igw();
    BOOST_TEST(code("Action=AttachInternetGateway&InternetGatewayId=" + second + "&VpcId=" + vpc) ==
               "Resource.AlreadyAssociated");
    BOOST_TEST(code("Action=AttachInternetGateway&InternetGatewayId=" + second +
                    "&VpcId=vpc-0123456789abcdef0") == "InvalidVpcID.NotFound");
    const auto described = ok("Action=DescribeInternetGateways&InternetGatewayId.1=" + igw);
    BOOST_TEST(element(element(described, "attachmentSet"), "vpcId") == vpc);
    BOOST_TEST(element(element(described, "attachmentSet"), "state") == "available");
    BOOST_TEST(count(ok("Action=DescribeInternetGateways&Filter.1.Name=attachment.vpc-id"
                        "&Filter.1.Value.1=" +
                        vpc),
                     "<internetGatewayId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeInternetGateways&Filter.1.Name=tag:team"
                        "&Filter.1.Value.1=a"),
                     "<internetGatewayId>") == 1U);
    // The route, shown with its gateway, active; blackhole once detached.
    ok("Action=CreateRoute&RouteTableId=" + table +
       "&DestinationCidrBlock=0.0.0.0/0&GatewayId=" + igw);
    const auto routes = ok("Action=DescribeRouteTables&RouteTableId.1=" + table);
    BOOST_TEST(routes.find("<gatewayId>" + igw + "</gatewayId>") != std::string::npos);
    BOOST_TEST(route_state(table, "destinationCidrBlock", "0.0.0.0/0") == "active");
    BOOST_TEST(count(ok("Action=DescribeRouteTables&Filter.1.Name=route.gateway-id"
                        "&Filter.1.Value.1=" +
                        igw),
                     "<routeSet>") == 1U);
    BOOST_TEST(code("Action=DeleteInternetGateway&InternetGatewayId=" + igw) ==
               "DependencyViolation");
    BOOST_TEST(code("Action=DeleteVpc&VpcId=" + vpc) == "DependencyViolation");
    BOOST_TEST(code("Action=DetachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + other) ==
               "Gateway.NotAttached");
    ok("Action=DetachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + vpc);
    BOOST_TEST(route_state(table, "destinationCidrBlock", "0.0.0.0/0") == "blackhole");
    BOOST_TEST(
        element(ok("Action=DescribeInternetGateways&InternetGatewayId.1=" + igw), "attachmentSet")
            .empty());
    // Attached again, the same route is active again; then a clean delete.
    ok("Action=AttachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + vpc);
    BOOST_TEST(route_state(table, "destinationCidrBlock", "0.0.0.0/0") == "active");
    ok("Action=DetachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + vpc);
    ok("Action=DeleteInternetGateway&InternetGatewayId=" + igw);
    BOOST_TEST(code("Action=DescribeInternetGateways&InternetGatewayId.1=" + igw) ==
               "InvalidInternetGatewayID.NotFound");
    BOOST_TEST(code("Action=DeleteInternetGateway&InternetGatewayId=igw-zz") ==
               "InvalidInternetGatewayId.Malformed");
    ok("Action=DeleteRoute&RouteTableId=" + table + "&DestinationCidrBlock=0.0.0.0/0");
    ok("Action=DeleteVpc&VpcId=" + vpc);
}

BOOST_FIXTURE_TEST_CASE(egress_only_gateways_take_ipv6_routes, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16", "&AmazonProvidedIpv6CidrBlock=true");
    const auto made =
        ok("Action=CreateEgressOnlyInternetGateway&VpcId=" + vpc + "&ClientToken=t-1");
    const auto eigw = element(made, "egressOnlyInternetGatewayId");
    BOOST_TEST(eigw.starts_with("eigw-"));
    BOOST_TEST(element(made, "clientToken") == "t-1");
    BOOST_TEST(element(element(made, "attachmentSet"), "state") == "attached");
    // The same token answers the same gateway, not a second one.
    BOOST_TEST(
        element(ok("Action=CreateEgressOnlyInternetGateway&VpcId=" + vpc + "&ClientToken=t-1"),
                "egressOnlyInternetGatewayId") == eigw);
    BOOST_TEST(code("Action=CreateEgressOnlyInternetGateway&VpcId=" + vpc) ==
               "Resource.AlreadyAssociated");
    const auto table = main_table(vpc);
    BOOST_TEST(code("Action=CreateRoute&RouteTableId=" + table +
                    "&DestinationCidrBlock=0.0.0.0/0&EgressOnlyInternetGatewayId=" + eigw) ==
               "InvalidParameterValue");
    ok("Action=CreateRoute&RouteTableId=" + table +
       "&DestinationIpv6CidrBlock=::/0&EgressOnlyInternetGatewayId=" + eigw);
    BOOST_TEST(ok("Action=DescribeRouteTables&RouteTableId.1=" + table)
                   .find("<egressOnlyInternetGatewayId>" + eigw) != std::string::npos);
    BOOST_TEST(route_state(table, "destinationIpv6CidrBlock", "::/0") == "active");
    BOOST_TEST(count(ok("Action=DescribeEgressOnlyInternetGateways"),
                     "<egressOnlyInternetGatewayId>") == 1U);
    BOOST_TEST(code("Action=CreateRoute&RouteTableId=" + table +
                    "&DestinationIpv6CidrBlock=::/0&GatewayId=" + eigw +
                    "&NetworkInterfaceId=eni-0123456789abcdef0") == "InvalidParameterCombination");
    ok("Action=DeleteEgressOnlyInternetGateway&EgressOnlyInternetGatewayId=" + eigw);
    BOOST_TEST(route_state(table, "destinationIpv6CidrBlock", "::/0") == "blackhole");
    BOOST_TEST(code("Action=DescribeEgressOnlyInternetGateways&EgressOnlyInternetGatewayId.1=" +
                    eigw) == "InvalidEgressOnlyInternetGatewayId.NotFound");
    BOOST_TEST(code("Action=DeleteEgressOnlyInternetGateway&EgressOnlyInternetGatewayId=" + eigw) ==
               "InvalidEgressOnlyInternetGatewayId.NotFound");
}

BOOST_FIXTURE_TEST_CASE(the_internet_gateway_quota_holds_per_account, fixture) {
    auth.who.account = "444455556666";
    auth.who.arn = "arn:aws:iam::444455556666:user/bob";
    const auto igw = make_igw();
    BOOST_TEST(code("Action=CreateInternetGateway") == "InternetGatewayLimitExceeded");
    // Another account neither sees nor counts it.
    auth.who.account = "111122223333";
    BOOST_TEST(code("Action=DescribeInternetGateways&InternetGatewayId.1=" + igw) ==
               "InvalidInternetGatewayID.NotFound");
    BOOST_TEST(count(ok("Action=DescribeInternetGateways"), "<internetGatewayId>") == 0U);
    make_igw();
}

BOOST_AUTO_TEST_CASE(the_edge_group_replays_and_restores_the_same_state) {
    const std::string me = "111122223333";
    const std::vector<ec2::edge_command> commands = {
        ec2::create_internet_gateway_command{me, 7, {{"k", "v"}}, 5},
        ec2::create_internet_gateway_command{me, 7, {}, 5},  // retried: no change
        ec2::create_internet_gateway_command{me, 8, {}, 5},
        ec2::attach_gateway_to_vpc_command{me, 7, 100},
        ec2::attach_gateway_to_vpc_command{me, 7, 100},  // retried
        ec2::attach_gateway_to_vpc_command{me, 8, 100},  // refused: the VPC has one
        ec2::detach_gateway_from_vpc_command{me, 8, 100},
        ec2::delete_internet_gateway_command{me, 8},
        ec2::delete_internet_gateway_command{"999988887777", 7},
    };
    ec2::edge_state_machine a;
    std::vector<ec2::edge_result> results;
    std::uint64_t index = 0;
    for (const auto& c : commands) {
        const auto bytes = ec2::encode_command(c);
        BOOST_TEST((ec2::encode_command(ec2::decode_edge_command(bytes)) == bytes));
        results.push_back(ec2::decode_edge_result(a.apply(bytes, ++index)));
    }
    BOOST_TEST(results.at(1)._duplicate);
    BOOST_TEST(results.at(4)._duplicate);
    BOOST_TEST(results.at(5)._code == "Resource.AlreadyAssociated");
    BOOST_TEST(results.at(6)._code == "Gateway.NotAttached");
    BOOST_TEST(results.at(7).ok());
    BOOST_TEST(results.at(8)._code == "InvalidInternetGatewayID.NotFound");
    // Four changes: two creates, one attach, one delete.
    BOOST_TEST(a.sequence() == 4U);
    BOOST_TEST(a.gateway_of_vpc(100)->_id == 7U);
    ec2::edge_state_machine b;
    b.restore_from_snapshot(a.get_state(), index);
    BOOST_TEST((b.get_state() == a.get_state()));
    BOOST_TEST(b.find_internet_gateway(7, me)->_tags.at("k") == "v");
    BOOST_TEST(b.find_internet_gateway(7, "999988887777") == nullptr);
    std::vector<std::byte> junk{std::byte{1}, std::byte{9}};
    BOOST_TEST(!ec2::decode_edge_result(b.apply(junk, index + 1)).ok());
}

BOOST_FIXTURE_TEST_CASE(elastic_ips_come_from_the_pool_and_need_a_gateway, fixture) {
    const auto vpc = make_vpc("10.9.0.0/16");
    const auto subnet = make_subnet(vpc, "10.9.1.0/24");
    const auto nic =
        element(ok("Action=CreateNetworkInterface&SubnetId=" + subnet), "networkInterfaceId");
    const auto igw = make_igw();

    const auto first = ok("Action=AllocateAddress&Domain=vpc");
    BOOST_TEST(element(first, "publicIp") == "198.51.100.1");
    const auto alloc = element(first, "allocationId");
    BOOST_TEST(alloc.starts_with("eipalloc-"));
    BOOST_TEST(code("Action=AllocateAddress&Domain=standard") == "UnsupportedOperation");

    // No gateway yet, so nothing can reach the address.
    BOOST_TEST(code("Action=AssociateAddress&AllocationId=" + alloc +
                    "&NetworkInterfaceId=" + nic) == "Gateway.NotAttached");
    ok("Action=AttachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + vpc);
    const auto assoc =
        element(ok("Action=AssociateAddress&AllocationId=" + alloc + "&NetworkInterfaceId=" + nic),
                "associationId");
    BOOST_TEST(assoc.starts_with("eipassoc-"));

    const auto described = ok("Action=DescribeAddresses&AllocationId.1=" + alloc);
    BOOST_TEST(element(described, "associationId") == assoc);
    BOOST_TEST(element(described, "networkInterfaceId") == nic);
    BOOST_TEST(count(ok("Action=DescribeAddresses&Filter.1.Name=network-interface-id"
                        "&Filter.1.Value.1=" +
                        nic),
                     "<allocationId>") == 1U);
    const auto interface = ok("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1=" + nic);
    BOOST_TEST(element(element(interface, "association"), "publicIp") == "198.51.100.1");

    // In use: neither released nor the gateway detached.
    BOOST_TEST(code("Action=ReleaseAddress&AllocationId=" + alloc) == "InvalidIPAddress.InUse");
    BOOST_TEST(code("Action=DetachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + vpc) ==
               "DependencyViolation");

    // The pool holds two addresses; a third allocation finds none.
    const auto alloc2 = element(ok("Action=AllocateAddress"), "allocationId");
    BOOST_TEST(code("Action=AllocateAddress") == "AddressLimitExceeded");

    // The second address takes over the interface only when asked to.
    BOOST_TEST(code("Action=AssociateAddress&AllocationId=" + alloc2 +
                    "&NetworkInterfaceId=" + nic) == "Resource.AlreadyAssociated");
    const auto assoc2 = element(ok("Action=AssociateAddress&AllocationId=" + alloc2 +
                                   "&NetworkInterfaceId=" + nic + "&AllowReassociation=true"),
                                "associationId");
    BOOST_TEST(
        element(ok("Action=DescribeAddresses&AllocationId.1=" + alloc), "associationId").empty());
    BOOST_TEST(code("Action=DisassociateAddress&AssociationId=" + assoc) ==
               "InvalidAssociationID.NotFound");

    // Deleting the interface frees its address.
    ok("Action=DeleteNetworkInterface&NetworkInterfaceId=" + nic);
    BOOST_TEST(
        element(ok("Action=DescribeAddresses&AllocationId.1=" + alloc2), "associationId").empty());
    BOOST_TEST(!assoc2.empty());
    ok("Action=DetachInternetGateway&InternetGatewayId=" + igw + "&VpcId=" + vpc);
    ok("Action=ReleaseAddress&AllocationId=" + alloc);
    ok("Action=ReleaseAddress&AllocationId=" + alloc2);
    BOOST_TEST(code("Action=ReleaseAddress&AllocationId=" + alloc) ==
               "InvalidAllocationID.NotFound");
    BOOST_TEST(count(ok("Action=DescribeAddresses"), "<allocationId>") == 0U);
    // Freed addresses go back to the pool.
    BOOST_TEST(element(ok("Action=AllocateAddress"), "publicIp") == "198.51.100.1");
}

BOOST_AUTO_TEST_CASE(the_edge_group_keeps_addresses_across_snapshots) {
    const std::string me = "111122223333";
    const std::vector<ec2::ipv4_cidr> pool = {{0xC6336400U, 30}};  // 198.51.100.0/30
    const ec2::address_association on_nic{40, 50, 100, 0x0A090105U, 0};
    const std::vector<ec2::edge_command> commands = {
        ec2::create_internet_gateway_command{me, 7, {}, 5},
        ec2::attach_gateway_to_vpc_command{me, 7, 100},
        ec2::allocate_address_command{me, 20, pool, 0, {{"k", "v"}}, 5},
        ec2::allocate_address_command{me, 20, pool, 0, {}, 5},  // retried
        ec2::allocate_address_command{me, 21, pool, 0, {}, 1},  // over the account's limit
        ec2::allocate_address_command{me, 21, pool, 0xC6336402U, {}, 5},
        ec2::associate_address_command{me, 20, on_nic, false},
        ec2::associate_address_command{me, 20, on_nic, false},  // retried
        ec2::detach_gateway_from_vpc_command{me, 7, 100},       // refused: mapped address
        ec2::release_address_command{me, 20},                   // refused: in use
        ec2::disassociate_address_command{me, 41, 0},           // unknown association
    };
    ec2::edge_state_machine a;
    std::vector<ec2::edge_result> results;
    std::uint64_t index = 0;
    for (const auto& c : commands) {
        const auto bytes = ec2::encode_command(c);
        BOOST_TEST((ec2::encode_command(ec2::decode_edge_command(bytes)) == bytes));
        results.push_back(ec2::decode_edge_result(a.apply(bytes, ++index)));
    }
    BOOST_TEST(results.at(2)._public_ip == 0xC6336401U);
    BOOST_TEST(results.at(3)._duplicate);
    BOOST_TEST(results.at(3)._public_ip == 0xC6336401U);
    BOOST_TEST(results.at(4)._code == "AddressLimitExceeded");
    BOOST_TEST(results.at(5)._public_ip == 0xC6336402U);
    BOOST_TEST(results.at(6).ok());
    BOOST_TEST(results.at(7)._duplicate);
    BOOST_TEST(results.at(8)._code == "DependencyViolation");
    BOOST_TEST(results.at(9)._code == "InvalidIPAddress.InUse");
    BOOST_TEST(results.at(10)._code == "InvalidAssociationID.NotFound");
    ec2::edge_state_machine b;
    b.restore_from_snapshot(a.get_state(), index);
    BOOST_TEST((b.get_state() == a.get_state()));
    BOOST_TEST(b.address_on(50, 0x0A090105U)->_id == 20U);
    BOOST_TEST(b.find_address(20, me)->_tags.at("k") == "v");
    // Deleting the interface drops its association.
    const auto dropped = ec2::decode_edge_result(
        b.apply(ec2::encode_command(ec2::disassociate_address_command{me, 0, 50}), ++index));
    BOOST_TEST(dropped.ok());
    BOOST_TEST(b.address_on(50, 0x0A090105U) == nullptr);
}
