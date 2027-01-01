// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Security groups in the EC2 network group (`.kiro/specs/ec2-compatible-api/`
// task 17b, Requirements 20.1-20.5 and 20.8-20.10): EC2's rule
// normalisation; each VPC's default group; groups, rules and their
// refusals (duplicates, quotas, peers in other VPCs, dependencies);
// interface memberships and tracking settings; the policy version; every
// server's frame bounds, checked before the commit; and a property test
// that replays random command sequences across leader changes and checks
// the invariants the SecurityPolicy builder relies on after every step.

#define BOOST_TEST_MODULE ec2_security_groups_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_network_group.hpp>

#include <cstdint>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;

namespace {

constexpr std::uint32_t ip(unsigned a, unsigned b, unsigned c, unsigned d) {
    return (a << 24U) | (b << 16U) | (c << 8U) | d;
}

const std::string k_account = "111122223333";

struct cluster {
    std::vector<std::vector<std::byte>> log{};
    std::vector<std::byte> snapshot{};
    std::uint64_t snapshot_index = 0;
    ec2::network_state_machine leader{};

    auto run(const ec2::network_command& c) -> ec2::network_result {
        log.push_back(ec2::encode_command(c));
        return ec2::decode_network_result(leader.apply(log.back(), log.size()));
    }
    void take_snapshot() {
        snapshot = leader.get_state();
        snapshot_index = log.size();
    }
    void change_leader() {
        ec2::network_state_machine fresh;
        if (!snapshot.empty()) {
            fresh.restore_from_snapshot(snapshot, snapshot_index);
        }
        for (auto i = snapshot_index; i < log.size(); ++i) {
            (void)fresh.apply(log.at(i), i + 1);
        }
        BOOST_REQUIRE(fresh.get_state() == leader.get_state());
        leader = std::move(fresh);
    }
};

struct ids {
    std::uint64_t next = 1;
    auto operator()() -> std::uint64_t { return next++; }
};

struct vpc_ids {
    std::uint64_t vpc = 0;
    std::uint64_t default_group = 0;
    std::uint64_t subnet = 0;
};

auto make_vpc(cluster& c, ids& id, std::uint32_t vni, bool ipv6 = false) -> vpc_ids {
    ec2::create_vpc_command v;
    v._account = k_account;
    v._vpc_id = id();
    v._vni = vni;
    v._block_association_id = id();
    v._cidr = {ip(10, 0, 0, 0), 16};
    if (ipv6) {
        ec2::ipv6_address p{};
        p.at(0) = 0xfd;
        p.at(6) = static_cast<std::uint8_t>(vni);
        v._ipv6 = ec2::ipv6_block{id(), p};
    }
    v._main_table_id = id();
    v._main_association_id = id();
    v._default_group_id = id();
    v._default_rule_ids = {id(), id()};
    if (ipv6) {
        v._default_rule_ids.push_back(id());
    }
    auto r = c.run(v);
    BOOST_REQUIRE_MESSAGE(r.ok(), r._code + ": " + r._message);
    ec2::create_subnet_command s;
    s._account = k_account;
    s._subnet_id = id();
    s._vpc_id = v._vpc_id;
    s._zone = "us-east-1a";
    s._cidr = {ip(10, 0, 0, 0), 20};
    r = c.run(s);
    BOOST_REQUIRE_MESSAGE(r.ok(), r._code + ": " + r._message);
    return {v._vpc_id, v._default_group_id, s._subnet_id};
}

auto make_group(cluster& c, ids& id, std::uint64_t vpc, const std::string& name)
    -> std::pair<std::uint64_t, ec2::network_result> {
    ec2::create_security_group_command g;
    g._account = k_account;
    g._group_id = id();
    g._vpc_id = vpc;
    g._name = name;
    g._description = "test group";
    g._egress_rule_id = id();
    auto r = c.run(g);
    return {g._group_id, r};
}

auto tcp(std::uint64_t id, std::int32_t port, std::uint32_t cidr = 0, std::uint8_t length = 0,
         ec2::rule_direction d = ec2::rule_direction::ingress) -> ec2::security_group_rule {
    ec2::security_group_rule r;
    r._id = id;
    r._direction = d;
    r._protocol = ec2::k_protocol_tcp;
    r._from = port;
    r._to = port;
    r._family = 4;
    r._prefix.at(0) = static_cast<std::uint8_t>(cidr >> 24U);
    r._prefix.at(1) = static_cast<std::uint8_t>(cidr >> 16U);
    r._prefix.at(2) = static_cast<std::uint8_t>(cidr >> 8U);
    r._prefix.at(3) = static_cast<std::uint8_t>(cidr);
    r._length = length;
    return r;
}

auto from_group(std::uint64_t id, std::uint64_t group) -> ec2::security_group_rule {
    ec2::security_group_rule r;
    r._id = id;
    r._all_protocols = true;
    r._family = ec2::k_peer_group;
    r._peer_group = group;
    return r;
}

auto authorize(cluster& c, std::uint64_t group, std::vector<ec2::security_group_rule> rules,
               ec2::security_group_limits limits = {}) -> ec2::network_result {
    return c.run(ec2::authorize_rules_command{k_account, group, std::move(rules), limits});
}

auto make_interface(cluster& c, ids& id, std::uint64_t subnet,
                    std::vector<std::uint64_t> groups = {}, ec2::security_group_limits limits = {})
    -> std::pair<std::uint64_t, ec2::network_result> {
    ec2::create_interface_command n;
    n._account = k_account;
    n._interface_id = id();
    n._subnet_id = subnet;
    n._groups = std::move(groups);
    n._limits = limits;
    auto r = c.run(n);
    return {n._interface_id, r};
}

auto attach(cluster& c, ids& id, std::uint64_t nic, std::uint64_t server) -> ec2::network_result {
    ec2::attach_interface_command a;
    a._account = k_account;
    a._interface_id = nic;
    a._attachment._attachment_id = id();
    a._attachment._instance_id = id();
    a._attachment._server_id = server;
    a._attachment._vtep.at(0) = 0xfd;
    a._attachment._vtep.at(15) = static_cast<std::uint8_t>(server);
    return c.run(a);
}

}  // namespace

// ---- normalisation ---------------------------------------------------------------

BOOST_AUTO_TEST_CASE(protocols_read_as_ec2_names_them) {
    ec2::security_group_rule r;
    BOOST_TEST(!ec2::parse_protocol("6", r));
    BOOST_TEST(ec2::protocol_name(r) == "tcp");
    BOOST_TEST(!ec2::parse_protocol("icmpv6", r));
    BOOST_TEST(r._protocol == ec2::k_protocol_icmpv6);
    BOOST_TEST(!ec2::parse_protocol("-1", r));
    BOOST_TEST(r._all_protocols);
    BOOST_TEST(ec2::protocol_name(r) == "-1");
    BOOST_TEST(!ec2::parse_protocol("50", r));
    BOOST_TEST(ec2::protocol_name(r) == "50");
    BOOST_TEST(ec2::parse_protocol("256", r).has_value());
    BOOST_TEST(ec2::parse_protocol("gre", r).has_value());
    BOOST_TEST(ec2::parse_protocol("", r).has_value());
}

BOOST_AUTO_TEST_CASE(rules_normalise_as_on_ec2) {
    auto r = tcp(1, 0);
    // TCP needs both ports, in range and in order; -1 to -1 is every port.
    BOOST_TEST(ec2::normalise_rule(r, std::nullopt, 22).has_value());
    BOOST_TEST(ec2::normalise_rule(r, 23, 22).has_value());
    BOOST_TEST(ec2::normalise_rule(r, 0, 65536).has_value());
    BOOST_TEST(!ec2::normalise_rule(r, -1, -1));
    BOOST_TEST((r._from == 0 && r._to == 65535));
    BOOST_TEST(!ec2::normalise_rule(r, 22, 22));
    // All protocols and port-less protocols drop the ports.
    r._all_protocols = true;
    BOOST_TEST(!ec2::normalise_rule(r, 22, 80));
    BOOST_TEST((r._from == -1 && r._to == -1 && r._protocol == 0));
    r._all_protocols = false;
    r._protocol = 50;
    BOOST_TEST(!ec2::normalise_rule(r, 1, 2));
    BOOST_TEST((r._from == -1 && r._to == -1));
    // ICMP: a code needs a type, and the family must match.
    r._protocol = ec2::k_protocol_icmp;
    BOOST_TEST(ec2::normalise_rule(r, -1, 0).has_value());
    BOOST_TEST(ec2::normalise_rule(r, 256, -1).has_value());
    BOOST_TEST(!ec2::normalise_rule(r, 8, -1));
    BOOST_TEST(!ec2::normalise_rule(r, std::nullopt, std::nullopt));
    BOOST_TEST((r._from == -1 && r._to == -1));
    r._protocol = ec2::k_protocol_icmpv6;
    BOOST_TEST(ec2::normalise_rule(r, 128, 0).has_value());  // IPv4 peer
    r._family = 6;
    BOOST_TEST(!ec2::normalise_rule(r, 128, 0));
    r._protocol = ec2::k_protocol_icmp;
    BOOST_TEST(ec2::normalise_rule(r, 8, 0).has_value());  // IPv6 peer
    // CIDRs without host bits, lengths within the family.
    auto c = tcp(1, 0, ip(10, 0, 0, 1), 8);
    BOOST_TEST(ec2::normalise_rule(c, 22, 22).has_value());
    c = tcp(1, 0, ip(10, 0, 0, 0), 33);
    BOOST_TEST(ec2::normalise_rule(c, 22, 22).has_value());
    c = tcp(1, 0, ip(10, 128, 0, 0), 9);
    BOOST_TEST(!ec2::normalise_rule(c, 22, 22));
    auto g = from_group(1, 0);
    BOOST_TEST(ec2::normalise_rule(g, std::nullopt, std::nullopt).has_value());
}

BOOST_AUTO_TEST_CASE(tracking_settings_stay_in_ec2s_ranges) {
    BOOST_TEST(!ec2::check_tracking({}));
    BOOST_TEST(!ec2::check_tracking({60, 60, 30}));
    BOOST_TEST(ec2::check_tracking({59, 180, 30}).has_value());
    BOOST_TEST(ec2::check_tracking({432'001, 180, 30}).has_value());
    BOOST_TEST(ec2::check_tracking({60, 181, 30}).has_value());
    BOOST_TEST(ec2::check_tracking({60, 180, 61}).has_value());
    BOOST_TEST(ec2::check_tracking({60, 180, 29}).has_value());
}

// ---- groups ----------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(every_vpc_gets_a_default_group_that_stays) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, true);
    const auto* g = c.leader.find_group(v.default_group);
    BOOST_REQUIRE(g != nullptr);
    BOOST_TEST(g->_default);
    BOOST_TEST(g->_name == "default");
    BOOST_TEST(c.leader.find_vpc(v.vpc)->_default_group_id == v.default_group);
    BOOST_TEST(c.leader.find_vpc(v.vpc)->_policy_version == 1U);
    // In from its own members, out to everywhere in both families.
    BOOST_REQUIRE(g->_rules.size() == 3U);
    BOOST_TEST(g->count(ec2::rule_direction::ingress) == 1U);
    const auto& in = g->_rules.front();
    BOOST_TEST((in._all_protocols && in._family == ec2::k_peer_group &&
                in._peer_group == v.default_group));
    BOOST_TEST(g->count(ec2::rule_direction::egress) == 2U);
    BOOST_TEST(c.leader.group_named(*c.leader.find_vpc(v.vpc), "default") == g);

    auto r = c.run(ec2::delete_security_group_command{k_account, v.default_group});
    BOOST_TEST(r._code == "CannotDelete");
    // A name reused in the VPC, and the reserved prefix.
    BOOST_TEST(make_group(c, id, v.vpc, "default").second._code == "InvalidGroup.Duplicate");
    BOOST_TEST(make_group(c, id, v.vpc, "sg-1").second._code == "InvalidParameterValue");
    // The VPC goes only once its own groups have.
    const auto [web, made] = make_group(c, id, v.vpc, "web");
    BOOST_REQUIRE(made.ok());
    BOOST_TEST(made._policy_version == 2U);
    BOOST_TEST(c.run(ec2::delete_subnet_command{k_account, v.subnet}).ok());
    BOOST_TEST(c.run(ec2::delete_vpc_command{k_account, v.vpc})._code == "DependencyViolation");
    BOOST_TEST(c.run(ec2::delete_security_group_command{k_account, web}).ok());
    BOOST_TEST(c.run(ec2::delete_vpc_command{k_account, v.vpc}).ok());
    BOOST_TEST(c.leader.find_group(v.default_group) == nullptr);
    BOOST_TEST(c.leader.security_groups().empty());
}

BOOST_AUTO_TEST_CASE(a_new_group_allows_everything_out_and_nothing_in) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    const auto [web, r] = make_group(c, id, v.vpc, "web");
    BOOST_REQUIRE(r.ok());
    const auto* g = c.leader.find_group(web);
    BOOST_REQUIRE(g->_rules.size() == 1U);
    BOOST_TEST((g->_rules.front()._direction == ec2::rule_direction::egress));
    BOOST_TEST(g->_rules.front()._all_protocols);
    BOOST_TEST(g->_rules.front()._length == 0U);
    // A retried proposal changes nothing.
    ec2::create_security_group_command again;
    again._account = k_account;
    again._group_id = web;
    again._vpc_id = v.vpc;
    again._name = "web";
    again._description = "test group";
    again._egress_rule_id = 999;
    BOOST_TEST(c.run(again)._duplicate);
    // Another account reads the VPC as absent.
    again._account = "444455556666";
    again._group_id = id();
    BOOST_TEST(c.run(again)._code == "InvalidVpcID.NotFound");
}

BOOST_AUTO_TEST_CASE(rules_are_unique_bounded_and_atomic) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    const auto [web, _] = make_group(c, id, v.vpc, "web");
    const auto before = c.leader.find_vpc(v.vpc)->_policy_version;
    auto r = authorize(c, web, {tcp(id(), 443), tcp(id(), 22, ip(10, 0, 0, 0), 8)});
    BOOST_REQUIRE_MESSAGE(r.ok(), r._code);
    BOOST_TEST(r._policy_version == before + 1);
    // The same permission again, under a new ID, is a duplicate; so is one
    // twice in one request. Neither changes anything.
    r = authorize(c, web, {tcp(id(), 80), tcp(id(), 443)});
    BOOST_TEST(r._code == "InvalidPermission.Duplicate");
    BOOST_TEST(r._message.find("TCP, from port: 443") != std::string::npos);
    BOOST_TEST(c.leader.find_group(web)->count(ec2::rule_direction::ingress) == 2U);
    BOOST_TEST(authorize(c, web, {tcp(id(), 81), tcp(id(), 81)})._code ==
               "InvalidPermission.Duplicate");
    // Rules keep EC2's key order.
    const auto& rules = c.leader.find_group(web)->_rules;
    BOOST_TEST(std::ranges::is_sorted(rules, ec2::rule_less));
    // The account's quota per group and direction.
    ec2::security_group_limits two{2, 5};
    BOOST_TEST(authorize(c, web, {tcp(id(), 8080)}, two)._code ==
               "RulesPerSecurityGroupLimitExceeded");
    BOOST_TEST(authorize(c, web, {tcp(id(), 8080, 0, 0, ec2::rule_direction::egress)}, two).ok());
    // Peers: a group of this VPC, not of another or of nobody.
    const auto other = make_vpc(c, id, 4097);
    BOOST_TEST(authorize(c, web, {from_group(id(), other.default_group)})._code ==
               "UnsupportedOperation");
    BOOST_TEST(authorize(c, web, {from_group(id(), 123456)})._code == "InvalidGroup.NotFound");
    BOOST_TEST(authorize(c, web, {from_group(id(), v.default_group)}).ok());
    BOOST_TEST(authorize(c, web, {from_group(id(), web)}).ok());  // itself
}

BOOST_AUTO_TEST_CASE(revokes_modifies_and_descriptions) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    const auto [web, _] = make_group(c, id, v.vpc, "web");
    const auto https = id();
    const auto ssh = id();
    BOOST_REQUIRE(authorize(c, web, {tcp(https, 443), tcp(ssh, 22)}).ok());
    const auto egress_rule = c.leader.find_group(web)->_rules.back()._id;
    // A missing rule refuses the whole revoke.
    ec2::revoke_rules_command rv{
        k_account, web, ec2::rule_direction::ingress, {tcp(0, 443), tcp(0, 8443)}, {}};
    BOOST_TEST(c.run(rv)._code == "InvalidPermission.NotFound");
    BOOST_TEST(c.leader.find_group(web)->_rules.size() == 3U);
    // By ID, in the wrong direction.
    rv = {k_account, web, ec2::rule_direction::ingress, {}, {egress_rule}};
    BOOST_TEST(c.run(rv)._code == "InvalidSecurityGroupRuleId.NotFound");
    rv = {k_account, web, ec2::rule_direction::ingress, {tcp(0, 443)}, {ssh}};
    BOOST_TEST(c.run(rv).ok());
    BOOST_TEST(c.leader.find_group(web)->_rules.size() == 1U);
    // Modify keeps the ID and direction and refuses a duplicate.
    const auto a = id();
    const auto b = id();
    BOOST_REQUIRE(authorize(c, web, {tcp(a, 80), tcp(b, 81)}).ok());
    BOOST_TEST(c.run(ec2::modify_rules_command{k_account, web, {tcp(a, 81)}})._code ==
               "InvalidPermission.Duplicate");
    auto moved = tcp(a, 8080, 0, 0, ec2::rule_direction::egress);
    BOOST_TEST(c.run(ec2::modify_rules_command{k_account, web, {moved}}).ok());
    const auto* r = c.leader.find_group(web)->find_rule(a);
    BOOST_REQUIRE(r != nullptr);
    BOOST_TEST((r->_direction == ec2::rule_direction::ingress && r->_from == 8080));
    BOOST_TEST(c.run(ec2::modify_rules_command{k_account, web, {tcp(777, 1)}})._code ==
               "InvalidSecurityGroupRuleId.NotFound");
    // Descriptions, by ID or by content, do not bump the policy.
    const auto version = c.leader.find_vpc(v.vpc)->_policy_version;
    auto by_id = tcp(b, 0);
    by_id._description = "by id";
    auto by_content = tcp(0, 8080);
    by_content._description = "by content";
    BOOST_TEST(c.run(ec2::rule_descriptions_command{
                         k_account, web, ec2::rule_direction::ingress, {by_id, by_content}})
                   .ok());
    BOOST_TEST(c.leader.find_group(web)->find_rule(a)->_description == "by content");
    BOOST_TEST(c.leader.find_group(web)->find_rule(b)->_description == "by id");
    BOOST_TEST(c.leader.find_vpc(v.vpc)->_policy_version == version);
    by_content._from = by_content._to = 9;
    BOOST_TEST(c.run(ec2::rule_descriptions_command{
                         k_account, web, ec2::rule_direction::ingress, {by_id, by_content}})
                   ._code == "InvalidPermission.NotFound");
    BOOST_TEST(c.leader.find_group(web)->find_rule(b)->_description == "by id");
}

// ---- memberships --------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(interfaces_join_groups_and_are_enforced) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    const auto [nic, r] = make_interface(c, id, v.subnet);
    BOOST_REQUIRE(r.ok());
    const auto* i = c.leader.find_interface(nic);
    BOOST_TEST(i->_enforced);
    BOOST_TEST((i->_groups == std::vector<std::uint64_t>{v.default_group}));
    const auto [a, ra] = make_group(c, id, v.vpc, "a");
    const auto [b, rb] = make_group(c, id, v.vpc, "b");
    const auto [nic2, r2] = make_interface(c, id, v.subnet, {b, a, b});
    BOOST_REQUIRE(r2.ok());
    BOOST_TEST((c.leader.find_interface(nic2)->_groups == std::vector<std::uint64_t>{a, b}));
    // Quotas, other VPCs, unknown groups.
    BOOST_TEST(make_interface(c, id, v.subnet, {a, b}, {60, 1}).second._code ==
               "SecurityGroupsPerInterfaceLimitExceeded");
    const auto other = make_vpc(c, id, 4097);
    BOOST_TEST(make_interface(c, id, v.subnet, {other.default_group}).second._code ==
               "InvalidParameterValue");
    BOOST_TEST(make_interface(c, id, v.subnet, {4242}).second._code == "InvalidGroup.NotFound");
    // Groups and tracking change through ModifyNetworkInterfaceAttribute.
    const auto version = c.leader.find_vpc(v.vpc)->_policy_version;
    ec2::set_interface_groups_command set{
        k_account, nic, std::vector<std::uint64_t>{a}, ec2::connection_tracking{60, 60, 30}, {}};
    auto s = c.run(set);
    BOOST_REQUIRE(s.ok());
    BOOST_TEST(s._policy_version == version + 1);
    BOOST_TEST((c.leader.find_interface(nic)->_groups == std::vector<std::uint64_t>{a}));
    BOOST_TEST(c.leader.find_interface(nic)->_tracking->_tcp_established == 60U);
    BOOST_TEST(c.run(set)._policy_version == version + 1);  // unchanged: no new version
    set._groups = std::vector<std::uint64_t>{};
    BOOST_TEST(c.run(set)._code == "InvalidParameterValue");
    set._groups.reset();
    set._tracking = ec2::connection_tracking{60, 60, 10};
    BOOST_TEST(c.run(set)._code == "InvalidParameterValue");
    // A group with members, or named by another group's rule, stays.
    BOOST_TEST(c.run(ec2::delete_security_group_command{k_account, a})._code ==
               "DependencyViolation");
    BOOST_REQUIRE(authorize(c, a, {from_group(id(), b)}).ok());
    BOOST_TEST(c.run(ec2::delete_interface_command{k_account, nic2}).ok());
    BOOST_TEST(c.run(ec2::delete_security_group_command{k_account, b})._code ==
               "DependencyViolation");
    // A rule naming its own group does not hold it.
    const auto [self, _] = make_group(c, id, v.vpc, "self");
    BOOST_REQUIRE(authorize(c, self, {from_group(id(), self)}).ok());
    BOOST_TEST(c.run(ec2::delete_security_group_command{k_account, self}).ok());
}

BOOST_AUTO_TEST_CASE(an_interface_made_before_groups_stays_unenforced) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    ec2::create_interface_command old;
    old._account = k_account;
    old._interface_id = id();
    old._subnet_id = v.subnet;
    // Encoded without task 17b's trailing fields, as an older front end did.
    auto bytes = ec2::encode_command(old);
    bytes.resize(bytes.size() - (4 + 1 + 1 + 8));
    c.log.push_back(bytes);
    BOOST_REQUIRE(ec2::decode_network_result(c.leader.apply(bytes, c.log.size())).ok());
    const auto* i = c.leader.find_interface(old._interface_id);
    BOOST_TEST(!i->_enforced);
    BOOST_TEST(i->_groups.empty());
    ec2::set_interface_groups_command set{
        k_account, old._interface_id, std::vector<std::uint64_t>{v.default_group}, {}, {}};
    BOOST_TEST(c.run(set)._code == "UnsupportedOperation");
    c.change_leader();
}

// ---- bounds ------------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(an_interfaces_groups_hold_at_most_1000_rules_a_direction) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    const ec2::security_group_limits big{600, 5};
    std::vector<std::uint64_t> groups;
    for (int g = 0; g < 2; ++g) {
        const auto [gid, _] = make_group(c, id, v.vpc, "g" + std::to_string(g));
        std::vector<ec2::security_group_rule> rules;
        for (int p = 0; p < 500; ++p) {
            rules.push_back(tcp(id(), (g * 1000) + p));
        }
        BOOST_REQUIRE(authorize(c, gid, rules, big).ok());
        groups.push_back(gid);
    }
    const auto [nic, r] = make_interface(c, id, v.subnet, groups);
    BOOST_REQUIRE_MESSAGE(r.ok(), r._code);  // 1,000 exactly
    const auto before = c.leader.get_state();
    auto one = authorize(c, groups.front(), {tcp(id(), 60000)}, big);
    BOOST_TEST(one._code == "RulesPerSecurityGroupLimitExceeded");
    BOOST_TEST((c.leader.get_state() == before));  // refused before the commit
    // Egress is counted apart: each group has one rule out.
    BOOST_TEST(
        authorize(c, groups.front(), {tcp(id(), 1, 0, 0, ec2::rule_direction::egress)}, big).ok());
}

BOOST_AUTO_TEST_CASE(a_servers_frame_stays_within_antikytheras_bounds) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    const ec2::security_group_limits big{1000, 5};
    // Five groups of 900 rules: any one fits a frame, all five do not.
    std::vector<std::uint64_t> groups;
    for (int g = 0; g < 5; ++g) {
        const auto [gid, _] = make_group(c, id, v.vpc, "g" + std::to_string(g));
        std::vector<ec2::security_group_rule> rules;
        for (int p = 0; p < 899; ++p) {
            rules.push_back(tcp(id(), (g * 1000) + p));
        }
        BOOST_REQUIRE(authorize(c, gid, rules, big).ok());
        groups.push_back(gid);
    }
    std::vector<std::uint64_t> nics;
    for (const auto g : groups) {
        const auto [nic, r] = make_interface(c, id, v.subnet, {g});
        BOOST_REQUIRE(r.ok());
        nics.push_back(nic);
    }
    for (std::size_t n = 0; n < 4; ++n) {
        BOOST_REQUIRE(attach(c, id, nics.at(n), 7).ok());  // 3,600 rules on server 7
    }
    BOOST_TEST(!c.leader.policy_fits(nics.at(4), 7));
    BOOST_TEST(c.leader.policy_fits(nics.at(4), 8));
    const auto before = c.leader.get_state();
    BOOST_TEST(attach(c, id, nics.at(4), 7)._code == "RulesPerSecurityGroupLimitExceeded");
    BOOST_TEST((c.leader.get_state() == before));
    BOOST_TEST(attach(c, id, nics.at(4), 8).ok());
    // Growing a group past a server's bound is refused too: a sixth group
    // of 449 rules (450 with its egress rule) brings server 7 to 4,050.
    const auto [sixth, _] = make_group(c, id, v.vpc, "sixth");
    std::vector<ec2::security_group_rule> rules;
    for (int p = 0; p < 449; ++p) {
        rules.push_back(tcp(id(), 30000 + p));
    }
    BOOST_REQUIRE(authorize(c, sixth, rules, big).ok());
    const auto [nic6, r6] = make_interface(c, id, v.subnet, {sixth});
    BOOST_REQUIRE(attach(c, id, nic6, 7).ok());
    std::vector<ec2::security_group_rule> more;
    for (int p = 0; p < 47; ++p) {
        more.push_back(tcp(id(), 40000 + p));
    }
    BOOST_TEST(authorize(c, sixth, more, big)._code == "RulesPerSecurityGroupLimitExceeded");
    more.resize(46);  // 4,096 exactly
    BOOST_TEST(authorize(c, sixth, more, big).ok());
}

BOOST_AUTO_TEST_CASE(attaching_and_detaching_members_bump_the_policy) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    const auto [nic, _] = make_interface(c, id, v.subnet);
    const auto version = c.leader.find_vpc(v.vpc)->_policy_version;
    const auto a = attach(c, id, nic, 3);
    BOOST_REQUIRE(a.ok());
    BOOST_TEST(a._policy_version == version + 1);
    const auto* i = c.leader.find_interface(nic);
    const auto d = c.run(ec2::detach_interface_command{k_account, i->_attachment->_attachment_id});
    BOOST_TEST(d._policy_version == version + 2);
    BOOST_TEST((d._servers == std::vector<std::uint64_t>{3}));
}

BOOST_AUTO_TEST_CASE(groups_take_tags) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096);
    ec2::tag_resource_command t{k_account,
                                "sg-0" + std::string(15, '0') + std::to_string(v.default_group),
                                {{"Name", std::string("d")}},
                                false};
    BOOST_REQUIRE(t._resource.size() == 20U);
    BOOST_TEST(c.run(t).ok());
    BOOST_TEST(c.leader.find_group(v.default_group)->_tags.at("Name") == "d");
}

// ---- replicas ------------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(random_sequences_keep_the_invariants_across_leader_changes) {
    std::mt19937_64 rng(20270101);
    for (int round = 0; round < 20; ++round) {
        cluster c;
        ids id;
        std::vector<vpc_ids> vpcs{make_vpc(c, id, 4096), make_vpc(c, id, 4097, true)};
        const auto pick = [&](auto n) { return static_cast<std::size_t>(rng() % n); };
        const ec2::security_group_limits limits{8, 3};
        for (int step = 0; step < 200; ++step) {
            const auto& v = vpcs.at(pick(vpcs.size()));
            const auto& sm = c.leader;
            const auto* vpc = sm.find_vpc(v.vpc);
            std::vector<std::uint64_t> groups(vpc->_groups.begin(), vpc->_groups.end());
            std::vector<std::uint64_t> nics(vpc->_interfaces.begin(), vpc->_interfaces.end());
            const auto any_group = [&] {
                // Sometimes another VPC's group, to exercise the refusal.
                if (pick(10) == 0) {
                    return vpcs.at(pick(vpcs.size())).default_group;
                }
                return groups.at(pick(groups.size()));
            };
            switch (pick(9)) {
                case 0:
                    (void)make_group(c, id, v.vpc, "g" + std::to_string(pick(6)));
                    break;
                case 1:
                    (void)c.run(ec2::delete_security_group_command{k_account, any_group()});
                    break;
                case 2: {
                    std::vector<ec2::security_group_rule> rules;
                    for (auto n = pick(3) + 1; n > 0; --n) {
                        auto r = pick(3) == 0 ? from_group(id(), any_group())
                                              : tcp(id(), static_cast<std::int32_t>(pick(12)));
                        if (pick(2) == 0) {
                            r._direction = ec2::rule_direction::egress;
                        }
                        rules.push_back(r);
                    }
                    (void)authorize(c, any_group(), rules, limits);
                    break;
                }
                case 3: {
                    const auto g = any_group();
                    const auto* rec = sm.find_group(g);
                    if (rec != nullptr && !rec->_rules.empty()) {
                        const auto& r = rec->_rules.at(pick(rec->_rules.size()));
                        (void)c.run(
                            ec2::revoke_rules_command{k_account, g, r._direction, {}, {r._id}});
                    }
                    break;
                }
                case 4:
                    (void)make_interface(c, id, v.subnet,
                                         pick(2) == 0 ? std::vector<std::uint64_t>{}
                                                      : std::vector{any_group(), any_group()},
                                         limits);
                    break;
                case 5:
                    if (!nics.empty()) {
                        (void)c.run(ec2::set_interface_groups_command{
                            k_account, nics.at(pick(nics.size())), std::vector{any_group()},
                            std::nullopt, limits});
                    }
                    break;
                case 6:
                    if (!nics.empty()) {
                        (void)attach(c, id, nics.at(pick(nics.size())), 1 + pick(3));
                    }
                    break;
                case 7:
                    if (!nics.empty()) {
                        const auto* i = sm.find_interface(nics.at(pick(nics.size())));
                        if (i->_attachment) {
                            (void)c.run(ec2::detach_interface_command{
                                k_account, i->_attachment->_attachment_id});
                        } else {
                            (void)c.run(ec2::delete_interface_command{k_account, i->_id});
                        }
                    }
                    break;
                default:
                    if (pick(3) == 0) {
                        c.take_snapshot();
                    }
                    c.change_leader();
                    break;
            }
            // The invariants the SecurityPolicy builder relies on.
            for (const auto& [gid, g] : c.leader.security_groups()) {
                BOOST_REQUIRE(c.leader.find_vpc(g._vpc_id) != nullptr);
                BOOST_REQUIRE(std::ranges::is_sorted(g._rules, ec2::rule_less));
                BOOST_REQUIRE(std::ranges::adjacent_find(g._rules, ec2::same_rule) ==
                              g._rules.end());
                BOOST_REQUIRE(g.count(ec2::rule_direction::ingress) <= limits._rules_per_group ||
                              g._default);
                for (const auto& r : g._rules) {
                    if (r._family == ec2::k_peer_group) {
                        const auto* p = c.leader.find_group(r._peer_group);
                        BOOST_REQUIRE(p != nullptr);
                        BOOST_REQUIRE(p->_vpc_id == g._vpc_id);
                    }
                }
            }
            for (const auto& [_, i] : c.leader.interfaces()) {
                BOOST_REQUIRE(i._enforced);
                BOOST_REQUIRE(!i._groups.empty());
                BOOST_REQUIRE(i._groups.size() <= limits._groups_per_interface);
                BOOST_REQUIRE(std::ranges::is_sorted(i._groups));
                for (const auto g : i._groups) {
                    BOOST_REQUIRE(c.leader.find_group(g)->_vpc_id == i._vpc_id);
                }
            }
            for (const auto& [_, vpc] : c.leader.vpcs()) {
                BOOST_REQUIRE(!c.leader.policy_refusal(vpc));
                BOOST_REQUIRE(c.leader.find_group(vpc._default_group_id)->_default);
            }
        }
        c.change_leader();
    }
}
