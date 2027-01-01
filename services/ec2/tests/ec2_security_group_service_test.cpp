// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The security group operations through the front end
// (`.kiro/specs/ec2-compatible-api/` task 17b, Requirements 20.1-20.6):
// each VPC's default group, creates and deletes with EC2's errors, rules
// added, described, revoked and changed, interfaces joining groups, and
// the account quotas.

#define BOOST_TEST_MODULE ec2_security_group_service_test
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
        // A small account for the quota tests.
        ec2::security_group_config::account_override small;
        small._limits._rules_per_group = 3;
        small._limits._groups_per_interface = 2;
        small._groups_per_region = 4;
        c._security_groups._accounts.emplace("444455556666", small);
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

    auto make_group(std::string_view vpc, std::string_view name) -> std::string {
        return element(ok("Action=CreateSecurityGroup&VpcId=" + std::string(vpc) +
                          "&GroupName=" + std::string(name) + "&GroupDescription=test"),
                       "groupId");
    }
};

}  // namespace

BOOST_FIXTURE_TEST_CASE(each_vpc_has_a_default_group, fixture) {
    // The default VPC's group answers by name.
    const auto by_name = ok("Action=DescribeSecurityGroups&GroupName.1=default");
    BOOST_TEST(count(by_name, "<groupName>default</groupName>") == 1U);
    BOOST_TEST(element(by_name, "groupId").starts_with("sg-"));
    const auto vpc = make_vpc("10.0.0.0/16", "&AmazonProvidedIpv6CidrBlock=true");
    const auto mine =
        ok("Action=DescribeSecurityGroups&Filter.1.Name=vpc-id&Filter.1.Value.1=" + vpc);
    BOOST_TEST(count(mine, "<groupName>default</groupName>") == 1U);
    const auto gid = element(mine, "groupId");
    // Ingress from itself, egress to everything over IPv4 and IPv6.
    const auto ingress = element(mine, "ipPermissions");
    BOOST_TEST(element(ingress, "ipProtocol") == "-1");
    BOOST_TEST(element(element(ingress, "groups"), "groupId") == gid);
    const auto egress = element(mine, "ipPermissionsEgress");
    BOOST_TEST(element(egress, "cidrIp") == "0.0.0.0/0");
    BOOST_TEST(element(egress, "cidrIpv6") == "::/0");
    const auto rules =
        ok("Action=DescribeSecurityGroupRules&Filter.1.Name=group-id&"
           "Filter.1.Value.1=" +
           gid);
    BOOST_TEST(count(rules, "<securityGroupRuleId>") == 3U);
    BOOST_TEST(code("Action=DeleteSecurityGroup&GroupId=" + gid) == "CannotDelete");
    // Deleting the VPC takes its default group with it.
    ok("Action=DeleteVpc&VpcId=" + vpc);
    BOOST_TEST(code("Action=DescribeSecurityGroups&GroupId.1=" + gid) == "InvalidGroup.NotFound");
}

BOOST_FIXTURE_TEST_CASE(groups_are_created_and_deleted, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto made = ok("Action=CreateSecurityGroup&VpcId=" + vpc +
                         "&GroupName=web&GroupDescription=web%20servers"
                         "&TagSpecification.1.ResourceType=security-group"
                         "&TagSpecification.1.Tag.1.Key=team&TagSpecification.1.Tag.1.Value=a");
    const auto gid = element(made, "groupId");
    BOOST_TEST(gid.starts_with("sg-"));
    BOOST_TEST(element(made, "securityGroupArn").ends_with(":security-group/" + gid));
    BOOST_TEST(element(made, "key") == "team");
    BOOST_TEST(code("Action=CreateSecurityGroup&VpcId=" + vpc +
                    "&GroupName=web&GroupDescription=again") == "InvalidGroup.Duplicate");
    BOOST_TEST(code("Action=CreateSecurityGroup&VpcId=" + vpc +
                    "&GroupName=default&GroupDescription=x") == "InvalidGroup.Reserved");
    BOOST_TEST(code("Action=CreateSecurityGroup&VpcId=" + vpc +
                    "&GroupName=sg-web&GroupDescription=x") == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateSecurityGroup&VpcId=" + vpc + "&GroupName=x") ==
               "MissingParameter");
    BOOST_TEST(code("Action=CreateSecurityGroup&VpcId=vpc-0123456789abcdef0&GroupName=x"
                    "&GroupDescription=x") == "InvalidVpcID.NotFound");
    BOOST_TEST(code("Action=DeleteSecurityGroup&GroupId=sg-zz") == "InvalidGroupId.Malformed");
    // Without a VPC the group goes in the default VPC.
    const auto in_default =
        element(ok("Action=CreateSecurityGroup&GroupName=app&GroupDescription=test"), "groupId");
    const auto described = ok("Action=DescribeSecurityGroups&GroupId.1=" + in_default);
    BOOST_TEST(
        element(described, "vpcId") ==
        element(ok("Action=DescribeVpcs&Filter.1.Name=is-default&Filter.1.Value.1=true"), "vpcId"));
    // A new group allows all egress and no ingress.
    const auto web = ok("Action=DescribeSecurityGroups&GroupId.1=" + gid);
    BOOST_TEST(element(web, "ipPermissions").empty());
    BOOST_TEST(element(element(web, "ipPermissionsEgress"), "cidrIp") == "0.0.0.0/0");
    BOOST_TEST(count(ok("Action=DescribeSecurityGroups&Filter.1.Name=tag:team&Filter.1.Value.1=a"),
                     "<groupId>") == 1U);
    // A VPC with a group of its own cannot be deleted.
    BOOST_TEST(code("Action=DeleteVpc&VpcId=" + vpc) == "DependencyViolation");
    ok("Action=DeleteSecurityGroup&GroupId=" + gid);
    BOOST_TEST(code("Action=DeleteSecurityGroup&GroupId=" + gid) == "InvalidGroup.NotFound");
    ok("Action=DeleteSecurityGroup&GroupName=app");
    ok("Action=DeleteVpc&VpcId=" + vpc);
}

BOOST_FIXTURE_TEST_CASE(rules_are_authorized_and_described, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto gid = make_group(vpc, "web");
    const auto peer = make_group(vpc, "lb");
    const auto added = ok("Action=AuthorizeSecurityGroupIngress&GroupId=" + gid +
                          "&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=443"
                          "&IpPermissions.1.ToPort=443"
                          "&IpPermissions.1.IpRanges.1.CidrIp=10.1.0.0/16"
                          "&IpPermissions.1.IpRanges.1.Description=office"
                          "&IpPermissions.1.UserIdGroupPairs.1.GroupId=" +
                          peer +
                          "&IpPermissions.2.IpProtocol=icmp&IpPermissions.2.FromPort=8"
                          "&IpPermissions.2.ToPort=-1"
                          "&IpPermissions.2.IpRanges.1.CidrIp=0.0.0.0/0");
    BOOST_TEST(count(added, "<securityGroupRuleId>") == 3U);
    BOOST_TEST(element(added, "isEgress") == "false");
    // The two port-443 peers share one permission.
    const auto g = ok("Action=DescribeSecurityGroups&GroupId.1=" + gid);
    const auto ingress = element(g, "ipPermissions");
    BOOST_TEST(count(ingress, "<ipProtocol>") == 2U);
    BOOST_TEST(ingress.find("<ipProtocol>tcp</ipProtocol><fromPort>443</fromPort>"
                            "<toPort>443</toPort>") != std::string::npos);
    BOOST_TEST(ingress.find("<cidrIp>10.1.0.0/16</cidrIp><description>office</description>") !=
               std::string::npos);
    BOOST_TEST(ingress.find("<groupId>" + peer + "</groupId>") != std::string::npos);
    BOOST_TEST(ingress.find("<ipProtocol>icmp</ipProtocol><fromPort>8</fromPort>"
                            "<toPort>-1</toPort>") != std::string::npos);
    BOOST_TEST(count(ok("Action=DescribeSecurityGroups&Filter.1.Name=ip-permission.from-port&"
                        "Filter.1.Value.1=443"),
                     "<groupId>" + gid) == 1U);
    // Errors: the same rule again, a bad CIDR, TCP without ports, an
    // unknown peer.
    const auto base =
        "Action=AuthorizeSecurityGroupIngress&GroupId=" + gid + "&IpPermissions.1.IpProtocol=tcp";
    BOOST_TEST(code(base + "&IpPermissions.1.FromPort=443&IpPermissions.1.ToPort=443"
                           "&IpPermissions.1.IpRanges.1.CidrIp=10.1.0.0/16") ==
               "InvalidPermission.Duplicate");
    BOOST_TEST(code(base + "&IpPermissions.1.FromPort=1&IpPermissions.1.ToPort=2"
                           "&IpPermissions.1.IpRanges.1.CidrIp=10.1.0.0/33") ==
               "InvalidParameterValue");
    BOOST_TEST(code(base + "&IpPermissions.1.IpRanges.1.CidrIp=10.1.0.0/16") != "");
    BOOST_TEST(code(base + "&IpPermissions.1.FromPort=1&IpPermissions.1.ToPort=2"
                           "&IpPermissions.1.UserIdGroupPairs.1.GroupId=sg-0123456789abcdef0") ==
               "InvalidGroup.NotFound");
    BOOST_TEST(code(base + "&IpPermissions.1.FromPort=1&IpPermissions.1.ToPort=2"
                           "&IpPermissions.1.PrefixListIds.1.PrefixListId=pl-1234") ==
               "UnsupportedOperation");
    // Egress rules need the group ID; the old top-level form works for
    // ingress by name in the default VPC.
    BOOST_TEST(code("Action=AuthorizeSecurityGroupEgress&GroupName=default"
                    "&IpPermissions.1.IpProtocol=-1&IpPermissions.1.IpRanges.1.CidrIp=1.0.0.0/8") ==
               "MissingParameter");
    ok("Action=AuthorizeSecurityGroupIngress&GroupName=default&IpProtocol=udp&FromPort=53"
       "&ToPort=53&CidrIp=10.0.0.0/8");
    BOOST_TEST(element(ok("Action=DescribeSecurityGroups&GroupName.1=default"), "ipPermissions")
                   .find("<cidrIp>10.0.0.0/8</cidrIp>") != std::string::npos);
    // The rules describe on their own, by ID and by group.
    const auto rid = element(added, "securityGroupRuleId");
    const auto one = ok("Action=DescribeSecurityGroupRules&SecurityGroupRuleId.1=" + rid);
    BOOST_TEST(element(one, "groupId") == gid);
    BOOST_TEST(element(one, "securityGroupRuleArn").ends_with(":security-group-rule/" + rid));
    BOOST_TEST(code("Action=DescribeSecurityGroupRules&SecurityGroupRuleId.1="
                    "sgr-0123456789abcdef0") == "InvalidSecurityGroupRuleId.NotFound");
    // Paging: four rules (three ingress and the egress), two a page.
    const auto page =
        ok("Action=DescribeSecurityGroupRules&MaxResults=5&Filter.1.Name=group-id&"
           "Filter.1.Value.1=" +
           gid);
    BOOST_TEST(count(page, "<securityGroupRuleId>") == 4U);
}

BOOST_FIXTURE_TEST_CASE(rules_are_revoked_and_changed, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto gid = make_group(vpc, "web");
    const std::string perm =
        "&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=22"
        "&IpPermissions.1.ToPort=22&IpPermissions.1.IpRanges.1.CidrIp=10.9.0.0/16";
    const auto added = ok("Action=AuthorizeSecurityGroupIngress&GroupId=" + gid + perm);
    const auto rid = element(added, "securityGroupRuleId");
    // A new description, by content then by ID.
    ok("Action=UpdateSecurityGroupRuleDescriptionsIngress&GroupId=" + gid +
       "&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=22&IpPermissions.1.ToPort=22"
       "&IpPermissions.1.IpRanges.1.CidrIp=10.9.0.0/16&IpPermissions.1.IpRanges.1.Description=ssh");
    BOOST_TEST(element(ok("Action=DescribeSecurityGroupRules&SecurityGroupRuleId.1=" + rid),
                       "description") == "ssh");
    ok("Action=UpdateSecurityGroupRuleDescriptionsIngress&GroupId=" + gid +
       "&SecurityGroupRuleDescription.1.SecurityGroupRuleId=" + rid +
       "&SecurityGroupRuleDescription.1.Description=bastion");
    BOOST_TEST(element(ok("Action=DescribeSecurityGroupRules&SecurityGroupRuleId.1=" + rid),
                       "description") == "bastion");
    // Modify keeps the ID and changes the content.
    ok("Action=ModifySecurityGroupRules&GroupId=" + gid +
       "&SecurityGroupRule.1.SecurityGroupRuleId=" + rid +
       "&SecurityGroupRule.1.SecurityGroupRule.IpProtocol=tcp"
       "&SecurityGroupRule.1.SecurityGroupRule.FromPort=2222"
       "&SecurityGroupRule.1.SecurityGroupRule.ToPort=2222"
       "&SecurityGroupRule.1.SecurityGroupRule.CidrIpv4=10.8.0.0/16");
    const auto changed = ok("Action=DescribeSecurityGroupRules&SecurityGroupRuleId.1=" + rid);
    BOOST_TEST(element(changed, "fromPort") == "2222");
    BOOST_TEST(element(changed, "cidrIpv4") == "10.8.0.0/16");
    BOOST_TEST(code("Action=ModifySecurityGroupRules&GroupId=" + gid +
                    "&SecurityGroupRule.1.SecurityGroupRuleId=" + rid +
                    "&SecurityGroupRule.1.SecurityGroupRule.IpProtocol=tcp"
                    "&SecurityGroupRule.1.SecurityGroupRule.FromPort=1"
                    "&SecurityGroupRule.1.SecurityGroupRule.ToPort=1") == "InvalidParameterValue");
    // The old content is gone; revoking it finds nothing.
    BOOST_TEST(code("Action=RevokeSecurityGroupIngress&GroupId=" + gid + perm) ==
               "InvalidPermission.NotFound");
    ok("Action=RevokeSecurityGroupIngress&GroupId=" + gid + "&SecurityGroupRuleId.1=" + rid);
    BOOST_TEST(
        element(ok("Action=DescribeSecurityGroups&GroupId.1=" + gid), "ipPermissions").empty());
    // Egress by content.
    ok("Action=RevokeSecurityGroupEgress&GroupId=" + gid +
       "&IpPermissions.1.IpProtocol=-1&IpPermissions.1.IpRanges.1.CidrIp=0.0.0.0/0");
    BOOST_TEST(element(ok("Action=DescribeSecurityGroups&GroupId.1=" + gid), "ipPermissionsEgress")
                   .empty());
}

BOOST_FIXTURE_TEST_CASE(interfaces_join_groups, fixture) {
    const auto vpc = make_vpc("10.0.0.0/16");
    const auto subnet = make_subnet(vpc, "10.0.1.0/24");
    const auto web = make_group(vpc, "web");
    const auto db = make_group(vpc, "db");
    const auto dflt = element(ok("Action=DescribeSecurityGroups&Filter.1.Name=vpc-id&"
                                 "Filter.1.Value.1=" +
                                 vpc + "&Filter.2.Name=group-name&Filter.2.Value.1=default"),
                              "groupId");
    // Without groups an interface joins the default group.
    const auto plain = ok("Action=CreateNetworkInterface&SubnetId=" + subnet);
    const auto plain_id = element(plain, "networkInterfaceId");
    BOOST_TEST(element(element(plain, "groupSet"), "groupId") == dflt);
    BOOST_TEST(element(element(plain, "groupSet"), "groupName") == "default");
    const auto nic =
        ok("Action=CreateNetworkInterface&SubnetId=" + subnet + "&SecurityGroupId.1=" + web +
           "&ConnectionTrackingSpecification.TcpEstablishedTimeout=600");
    const auto nid = element(nic, "networkInterfaceId");
    BOOST_TEST(element(element(nic, "groupSet"), "groupId") == web);
    BOOST_TEST(element(nic, "tcpEstablishedTimeout") == "600");
    BOOST_TEST(code("Action=CreateNetworkInterface&SubnetId=" + subnet +
                    "&ConnectionTrackingSpecification.UdpTimeout=5") != "");
    BOOST_TEST(count(ok("Action=DescribeNetworkInterfaces&Filter.1.Name=group-id&"
                        "Filter.1.Value.1=" +
                        web),
                     "<networkInterfaceId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeNetworkInterfaces&Filter.1.Name=group-name&"
                        "Filter.1.Value.1=default"),
                     "<networkInterfaceId>" + plain_id) == 1U);
    // A group in use cannot be deleted.
    BOOST_TEST(code("Action=DeleteSecurityGroup&GroupId=" + web) == "DependencyViolation");
    // Moving the interface to other groups frees it.
    ok("Action=ModifyNetworkInterfaceAttribute&NetworkInterfaceId=" + nid +
       "&SecurityGroupId.1=" + db + "&SecurityGroupId.2=" + dflt);
    const auto moved = ok("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1=" + nid);
    BOOST_TEST(count(element(moved, "groupSet"), "<groupId>") == 2U);
    BOOST_TEST(element(moved, "groupSet").find(web) == std::string::npos);
    ok("Action=DeleteSecurityGroup&GroupId=" + web);
    // The other attributes.
    ok("Action=ModifyNetworkInterfaceAttribute&NetworkInterfaceId=" + nid +
       "&SourceDestCheck.Value=false");
    ok("Action=ModifyNetworkInterfaceAttribute&NetworkInterfaceId=" + nid +
       "&Description.Value=primary");
    const auto after = ok("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1=" + nid);
    BOOST_TEST(element(after, "sourceDestCheck") == "false");
    BOOST_TEST(element(after, "description") == "primary");
    BOOST_TEST(code("Action=ModifyNetworkInterfaceAttribute&NetworkInterfaceId=" + nid) ==
               "MissingParameter");
    // A group of another VPC is refused.
    const auto other = make_group(make_vpc("10.1.0.0/16"), "other");
    BOOST_TEST(code("Action=ModifyNetworkInterfaceAttribute&NetworkInterfaceId=" + nid +
                    "&SecurityGroupId.1=" + other) != "");
}

BOOST_FIXTURE_TEST_CASE(account_quotas_hold, fixture) {
    auth.who.account = "444455556666";
    auth.who.arn = "arn:aws:iam::444455556666:user/bob";
    const auto vpc = make_vpc("10.0.0.0/16");
    // Four groups a region: the two VPCs' default groups and two more.
    make_group(vpc, "a");
    const auto b = make_group(vpc, "b");
    BOOST_TEST(code("Action=CreateSecurityGroup&VpcId=" + vpc +
                    "&GroupName=c&GroupDescription=x") == "SecurityGroupLimitExceeded");
    const auto a = element(ok("Action=DescribeSecurityGroups&Filter.1.Name=group-name&"
                              "Filter.1.Value.1=a"),
                           "groupId");
    // Three rules a group per direction: the egress one and two more.
    const auto rule = [&](int port) {
        return "Action=AuthorizeSecurityGroupEgress&GroupId=" + a +
               "&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=" + std::to_string(port) +
               "&IpPermissions.1.ToPort=" + std::to_string(port) +
               "&IpPermissions.1.IpRanges.1.CidrIp=10.0.0.0/8";
    };
    ok(rule(1));
    ok(rule(2));
    BOOST_TEST(code(rule(3)) == "RulesPerSecurityGroupLimitExceeded");
    // Two groups an interface.
    const auto subnet = make_subnet(vpc, "10.0.1.0/24");
    const auto dflt = element(ok("Action=DescribeSecurityGroups&Filter.1.Name=vpc-id&"
                                 "Filter.1.Value.1=" +
                                 vpc + "&Filter.2.Name=group-name&Filter.2.Value.1=default"),
                              "groupId");
    BOOST_TEST(code("Action=CreateNetworkInterface&SubnetId=" + subnet + "&SecurityGroupId.1=" + a +
                    "&SecurityGroupId.2=" + dflt + "&SecurityGroupId.3=" + b) ==
               "SecurityGroupsPerInterfaceLimitExceeded");
    ok("Action=CreateNetworkInterface&SubnetId=" + subnet + "&SecurityGroupId.1=" + a +
       "&SecurityGroupId.2=" + dflt);
    // Another account sees none of these groups.
    auth.who.account = "111122223333";
    BOOST_TEST(code("Action=DescribeSecurityGroups&GroupId.1=" + a) == "InvalidGroup.NotFound");
}
