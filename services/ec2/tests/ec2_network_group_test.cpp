// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The EC2 network group (`.kiro/specs/ec2-compatible-api/` task 10,
// Requirements 11.1-11.11): the command codec; VPC blocks, subnets and
// their address pools, route tables, routes and associations, interfaces
// and their attachments, each with EC2's refusals; config and map
// versions; members and convergence; and a property test that replays
// random command sequences across leader changes (state rebuilt from a
// snapshot plus the log tail) and checks the invariants the frames rely
// on after every step.

#define BOOST_TEST_MODULE ec2_network_group_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_ids.hpp>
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

auto v6(std::initializer_list<std::uint8_t> head) -> ec2::ipv6_address {
    ec2::ipv6_address a{};
    std::size_t i = 0;
    for (const auto b : head) {
        a.at(i++) = b;
    }
    return a;
}

auto v4route(std::uint32_t a) -> ec2::ipv6_address {
    return v6({static_cast<std::uint8_t>(a >> 24U), static_cast<std::uint8_t>(a >> 16U),
               static_cast<std::uint8_t>(a >> 8U), static_cast<std::uint8_t>(a)});
}

const std::string k_account = "111122223333";

/// A replicated log over network state machines, as in the catalog test.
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

// IDs as the catalog would hand them out.
struct ids {
    std::uint64_t next = 1;
    auto operator()() -> std::uint64_t { return next++; }
};

auto make_vpc(cluster& c, ids& id, std::uint32_t vni, ec2::ipv4_cidr cidr,
              std::optional<ec2::ipv6_address> six = std::nullopt) -> ec2::create_vpc_command {
    ec2::create_vpc_command v;
    v._account = k_account;
    v._vpc_id = id();
    v._vni = vni;
    v._block_association_id = id();
    v._cidr = cidr;
    if (six) {
        v._ipv6 = ec2::ipv6_block{id(), *six};
    }
    v._main_table_id = id();
    v._main_association_id = id();
    const auto r = c.run(v);
    BOOST_REQUIRE_MESSAGE(r.ok(), r._code + ": " + r._message);
    return v;
}

auto make_subnet(cluster& c, ids& id, std::uint64_t vpc, ec2::ipv4_cidr cidr) -> std::uint64_t {
    ec2::create_subnet_command s;
    s._account = k_account;
    s._subnet_id = id();
    s._vpc_id = vpc;
    s._zone = "us-east-1a";
    s._cidr = cidr;
    const auto r = c.run(s);
    BOOST_REQUIRE_MESSAGE(r.ok(), r._code + ": " + r._message);
    return s._subnet_id;
}

auto make_interface(cluster& c, ids& id, std::uint64_t subnet, std::uint32_t extra = 0)
    -> std::pair<std::uint64_t, ec2::network_result> {
    ec2::create_interface_command n;
    n._account = k_account;
    n._interface_id = id();
    n._subnet_id = subnet;
    n._mac = 0x02'4b'59'00'00'00ULL + n._interface_id;
    n._ipv4_count = extra;
    auto r = c.run(n);
    return {n._interface_id, r};
}

auto attach(cluster& c, ids& id, std::uint64_t nic, std::uint64_t instance, std::uint64_t server,
            std::uint32_t device = 0) -> std::pair<std::uint64_t, ec2::network_result> {
    ec2::attach_interface_command a;
    a._account = k_account;
    a._interface_id = nic;
    a._attachment._attachment_id = id();
    a._attachment._instance_id = instance;
    a._attachment._server_id = server;
    a._attachment._vtep =
        v6({0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, static_cast<std::uint8_t>(server)});
    a._attachment._device_index = device;
    auto r = c.run(a);
    return {a._attachment._attachment_id, r};
}

auto sg_rule(std::uint64_t id, std::int32_t port) -> ec2::security_group_rule {
    ec2::security_group_rule r;
    r._id = id;
    r._protocol = ec2::k_protocol_tcp;
    r._from = port;
    r._to = port;
    r._description = "https";
    return r;
}

auto route(std::uint64_t table, std::uint32_t prefix, std::uint8_t length, std::uint64_t nic)
    -> ec2::put_route_command {
    ec2::put_route_command r;
    r._account = k_account;
    r._table_id = table;
    r._family = 4;
    r._prefix = v4route(prefix);
    r._length = length;
    r._interface_id = nic;
    return r;
}

}  // namespace

BOOST_AUTO_TEST_CASE(commands_round_trip_through_the_codec) {
    std::vector<ec2::network_command> all = {
        ec2::create_vpc_command{k_account,
                                1,
                                4096,
                                2,
                                {ip(10, 0, 0, 0), 16},
                                ec2::ipv6_block{3, v6({0xfd, 1})},
                                4,
                                5,
                                true,
                                {{"k", "v"}}},
        ec2::delete_vpc_command{k_account, 1},
        ec2::associate_vpc_cidr_command{k_account, 1, 6, {ip(10, 1, 0, 0), 16}, v6({0xfd})},
        ec2::disassociate_vpc_cidr_command{k_account, 6},
        ec2::create_subnet_command{
            k_account, 7, 1, "us-east-1a", {ip(10, 0, 1, 0), 24}, std::nullopt, true, {}},
        ec2::delete_subnet_command{k_account, 7},
        ec2::modify_subnet_command{k_account, 7, true},
        ec2::associate_subnet_cidr_command{k_account, 7, 8, v6({0xfd, 1, 0, 0, 0, 0, 0, 1})},
        ec2::disassociate_subnet_cidr_command{k_account, 8},
        ec2::create_route_table_command{k_account, 9, 1, {}},
        ec2::delete_route_table_command{k_account, 9},
        ec2::associate_route_table_command{k_account, 10, 9, 7},
        ec2::disassociate_route_table_command{k_account, 10},
        ec2::replace_route_table_association_command{k_account, 5, 11, 9},
        route(9, 0, 0, 12),
        ec2::delete_route_command{k_account, 9, 4, {}, 0},
        ec2::create_interface_command{k_account,
                                      12,
                                      7,
                                      0x024b59000001,
                                      "d",
                                      {ip(10, 0, 1, 9)},
                                      2,
                                      {v6({0xfd})},
                                      1,
                                      false,
                                      {{"a", ""}}},
        ec2::delete_interface_command{k_account, 12},
        ec2::attach_interface_command{k_account, 12, {13, 14, 15, v6({0xfd}), 1, true, 99}},
        ec2::detach_interface_command{k_account, 13},
        ec2::modify_interface_command{k_account, 12, false, std::string("x")},
        ec2::tag_resource_command{k_account,
                                  "vpc-00000000000000001",
                                  {{"k", std::string("v")}, {"j", std::nullopt}},
                                  true},
        ec2::map_applied_command{1, 15, 3},
        ec2::create_security_group_command{k_account, 20, 1, "web", "d", 21, {{"k", "v"}}},
        ec2::delete_security_group_command{k_account, 20},
        ec2::authorize_rules_command{k_account, 20, {sg_rule(22, 443)}, {}},
        ec2::revoke_rules_command{
            k_account, 20, ec2::rule_direction::egress, {sg_rule(0, 80)}, {22}},
        ec2::modify_rules_command{k_account, 20, {sg_rule(22, 8443)}},
        ec2::rule_descriptions_command{
            k_account, 20, ec2::rule_direction::ingress, {sg_rule(22, 1)}},
        ec2::set_interface_groups_command{k_account,
                                          12,
                                          std::vector<std::uint64_t>{20},
                                          ec2::connection_tracking{60, 60, 30},
                                          {10, 3}},
        ec2::attach_internet_gateway_command{k_account, 1, 30},
        ec2::detach_internet_gateway_command{k_account, 1, 30},
        ec2::create_egress_gateway_command{k_account, 1, 31, {{"k", "v"}}},
        ec2::delete_egress_gateway_command{k_account, 31},
        ec2::create_nat_gateway_command{
            k_account, 32,
            ec2::create_interface_command{k_account, 33, 3, 0, "nat", {ip(10, 0, 1, 7)}}},
        ec2::delete_nat_gateway_command{k_account, 32},
    };
    BOOST_REQUIRE(all.size() == std::variant_size_v<ec2::network_command>);
    // A gateway route carries its target's kind and ID.
    auto to_gateway = route(9, 0, 0, 0);
    to_gateway._gateway_kind = ec2::route_target::internet_gateway;
    to_gateway._gateway_id = 30;
    all.push_back(to_gateway);
    for (const auto& c : all) {
        const auto bytes = ec2::encode_command(c);
        const auto back = ec2::decode_network_command(bytes);
        BOOST_TEST(back.index() == c.index());
        BOOST_TEST((ec2::encode_command(back) == bytes));
    }
    ec2::network_state_machine sm;
    const std::vector<std::byte> junk = {std::byte{1}, std::byte{200}};
    BOOST_TEST(!ec2::decode_network_result(sm.apply(junk, 1)).ok());
}

BOOST_AUTO_TEST_CASE(a_vpc_starts_with_a_main_table_and_its_local_route) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const auto* rec = c.leader.find_vpc(v._vpc_id);
    BOOST_REQUIRE(rec != nullptr);
    BOOST_TEST(rec->_config_version == 1U);
    BOOST_TEST(rec->_map_version == 1U);
    const auto* main = c.leader.find_table(v._main_table_id);
    BOOST_REQUIRE(main != nullptr);
    BOOST_TEST(main->_main);
    BOOST_TEST(main->_number == 1U);
    BOOST_REQUIRE(main->_routes.size() == 1U);
    BOOST_TEST((main->_routes[0]._target == ec2::route_target::local));
    BOOST_TEST(main->_routes[0]._length == 16U);

    // A retried proposal of the same create changes nothing.
    const auto again = c.run(v);
    BOOST_TEST(again.ok());
    BOOST_TEST(again._duplicate);
    BOOST_TEST(c.leader.find_vpc(v._vpc_id)->_config_version == 1U);

    // Sizes and host bits.
    auto bad = v;
    bad._vpc_id = id();
    bad._vni = 4097;
    bad._main_table_id = id();
    bad._cidr = {ip(10, 0, 0, 0), 8};
    BOOST_TEST(c.run(bad)._code == "InvalidVpc.Range");
    bad._cidr = {ip(10, 0, 0, 1), 16};
    BOOST_TEST(c.run(bad)._code == "InvalidParameterValue");
    // Another account sees nothing.
    BOOST_TEST(c.run(ec2::delete_vpc_command{"999999999999", v._vpc_id})._code ==
               "InvalidVpcID.NotFound");
}

BOOST_AUTO_TEST_CASE(cidr_blocks_follow_ec2s_rules_and_carry_local_routes) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const auto rt = id();
    BOOST_TEST(c.run(ec2::create_route_table_command{k_account, rt, v._vpc_id, {}}).ok());
    const auto assoc = [&](ec2::ipv4_cidr cidr) {
        return c.run(
            ec2::associate_vpc_cidr_command{k_account, v._vpc_id, id(), cidr, std::nullopt});
    };
    BOOST_TEST(assoc({ip(10, 0, 128, 0), 17})._code == "InvalidVpc.Range");  // overlaps
    BOOST_TEST(assoc({ip(10, 1, 0, 0), 15})._code == "InvalidVpc.Range");    // too big
    for (unsigned b = 1; b <= 4; ++b) {
        BOOST_TEST(assoc({ip(10, b, 0, 0), 16}).ok());
    }
    BOOST_TEST(assoc({ip(10, 5, 0, 0), 16})._code == "CidrLimitExceeded");
    for (const auto t : {v._main_table_id, rt}) {
        BOOST_TEST(c.leader.find_table(t)->_routes.size() == 5U);
    }
    BOOST_TEST(c.leader.find_vpc(v._vpc_id)->_config_version == 6U);

    // The primary stays; a block a subnet uses stays.
    BOOST_TEST(
        c.run(ec2::disassociate_vpc_cidr_command{k_account, v._block_association_id})._code ==
        "OperationNotPermitted");
    const auto* rec = c.leader.find_vpc(v._vpc_id);
    const auto second = rec->_ipv4.at(1)._association_id;
    make_subnet(c, id, v._vpc_id, {ip(10, 1, 0, 0), 24});
    BOOST_TEST(c.run(ec2::disassociate_vpc_cidr_command{k_account, second})._code ==
               "IncorrectState");
    const auto third = rec->_ipv4.at(2)._association_id;
    BOOST_TEST(c.run(ec2::disassociate_vpc_cidr_command{k_account, third}).ok());
    BOOST_TEST(c.leader.find_table(rt)->_routes.size() == 4U);
    BOOST_TEST(c.run(ec2::disassociate_vpc_cidr_command{k_account, third})._code ==
               "InvalidAssociationID.NotFound");

    // IPv6: one /56, its local route in every table.
    const auto six = v6({0xfd, 0x4b, 0x59, 0, 0, 0x10, 0});
    BOOST_TEST(c.run(ec2::associate_vpc_cidr_command{k_account, v._vpc_id, id(), {}, six}).ok());
    BOOST_TEST(c.run(ec2::associate_vpc_cidr_command{k_account, v._vpc_id, id(), {}, six})._code ==
               "CidrLimitExceeded");
    BOOST_TEST(c.leader.find_table(rt)->_routes.back()._family == 6U);
}

BOOST_AUTO_TEST_CASE(subnets_are_inside_a_block_and_never_overlap) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 1, 0}));
    ec2::create_subnet_command s;
    s._account = k_account;
    s._vpc_id = v._vpc_id;
    s._zone = "us-east-1a";
    s._subnet_id = id();
    s._cidr = {ip(10, 1, 0, 0), 24};
    BOOST_TEST(c.run(s)._code == "InvalidSubnet.Range");  // outside the VPC
    s._cidr = {ip(10, 0, 0, 0), 29};
    BOOST_TEST(c.run(s)._code == "InvalidSubnet.Range");  // smaller than /28
    s._cidr = {ip(10, 0, 0, 0), 24};
    BOOST_TEST(c.run(s).ok());
    s._subnet_id = id();
    s._cidr = {ip(10, 0, 0, 128), 25};
    BOOST_TEST(c.run(s)._code == "InvalidSubnet.Conflict");
    s._cidr = {ip(10, 0, 1, 0), 24};
    s._ipv6 = ec2::ipv6_block{id(), v6({0xfd, 0x4b, 0x59, 0, 0, 1, 0, 1})};
    BOOST_TEST(c.run(s).ok());
    s._subnet_id = id();
    s._cidr = {ip(10, 0, 2, 0), 24};
    BOOST_TEST(c.run(s)._code == "InvalidSubnet.Conflict");  // same /64
    s._ipv6 = ec2::ipv6_block{id(), v6({0xfd, 0x4b, 0x59, 0, 0, 2, 0, 1})};
    BOOST_TEST(c.run(s)._code == "InvalidSubnet.Range");  // outside the /56
}

BOOST_AUTO_TEST_CASE(a_vpc_holds_at_most_200_subnets) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    for (unsigned i = 0; i < ec2::k_max_vpc_subnets; ++i) {
        make_subnet(c, id, v._vpc_id, {ip(10, 0, i, 0), 24});
    }
    ec2::create_subnet_command s{
        k_account, id(), v._vpc_id, "us-east-1a", {ip(10, 0, 250, 0), 24}, std::nullopt, false, {}};
    BOOST_TEST(c.run(s)._code == "SubnetLimitExceeded");
}

BOOST_AUTO_TEST_CASE(addresses_skip_the_five_reserved_and_run_out) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const auto sn = make_subnet(c, id, v._vpc_id, {ip(10, 0, 0, 0), 28});
    BOOST_TEST(c.leader.find_subnet(sn)->_free4 == 11U);
    std::set<std::uint32_t> given;
    for (int i = 0; i < 11; ++i) {
        auto [nic, r] = make_interface(c, id, sn);
        BOOST_REQUIRE(r.ok());
        BOOST_REQUIRE(r._ipv4.size() == 1U);
        given.insert(r._ipv4[0]);
    }
    BOOST_TEST(given.size() == 11U);
    BOOST_TEST(*given.begin() == ip(10, 0, 0, 4));
    BOOST_TEST(*given.rbegin() == ip(10, 0, 0, 14));
    BOOST_TEST(make_interface(c, id, sn).second._code == "InsufficientFreeAddressesInSubnet");

    // Asked-for addresses: reserved, taken, outside.
    const auto sn2 = make_subnet(c, id, v._vpc_id, {ip(10, 0, 1, 0), 24});
    ec2::create_interface_command n{k_account, id(), sn2, 0x024b59000100, "", {ip(10, 0, 1, 2)}};
    BOOST_TEST(c.run(n)._code == "InvalidParameterValue");
    n._ipv4 = {ip(10, 0, 1, 50)};
    BOOST_TEST(c.run(n).ok());
    n._interface_id = id();
    BOOST_TEST(c.run(n)._code == "InvalidIPAddress.InUse");
    n._ipv4 = {ip(10, 0, 2, 50)};
    BOOST_TEST(c.run(n)._code == "InvalidParameterValue");

    // Deleting an interface returns its addresses.
    const auto* rec = c.leader.find_vpc(v._vpc_id);
    const auto first = *rec->_interfaces.begin();
    BOOST_TEST(c.run(ec2::delete_interface_command{k_account, first}).ok());
    BOOST_TEST(c.leader.find_subnet(sn)->_free4 == 1U);
    BOOST_TEST(make_interface(c, id, sn).second._ipv4.at(0) == ip(10, 0, 0, 4));
}

BOOST_AUTO_TEST_CASE(ipv6_addresses_come_from_the_subnets_64) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 1, 0}));
    const auto sn = make_subnet(c, id, v._vpc_id, {ip(10, 0, 0, 0), 24});
    const auto prefix = v6({0xfd, 0x4b, 0x59, 0, 0, 1, 0, 7});
    BOOST_TEST(c.run(ec2::associate_subnet_cidr_command{k_account, sn, id(), prefix}).ok());
    BOOST_TEST(c.run(ec2::modify_subnet_command{k_account, sn, true}).ok());
    auto [nic, r] = make_interface(c, id, sn);
    BOOST_REQUIRE(r.ok());
    BOOST_REQUIRE(r._ipv6.size() == 1U);  // assigned on creation
    BOOST_TEST(r._ipv6[0][7] == 7U);
    BOOST_TEST(r._ipv6[0][15] == ec2::k_first_ipv6_host);
    const auto assoc = c.leader.find_subnet(sn)->_ipv6->_association_id;
    BOOST_TEST(c.run(ec2::disassociate_subnet_cidr_command{k_account, assoc})._code ==
               "IncorrectState");
    BOOST_TEST(c.run(ec2::delete_interface_command{k_account, nic}).ok());
    BOOST_TEST(c.run(ec2::disassociate_subnet_cidr_command{k_account, assoc}).ok());
}

BOOST_AUTO_TEST_CASE(route_tables_and_associations) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const auto sn = make_subnet(c, id, v._vpc_id, {ip(10, 0, 0, 0), 24});
    const auto rt = id();
    BOOST_TEST(c.run(ec2::create_route_table_command{k_account, rt, v._vpc_id, {}}).ok());
    BOOST_TEST(c.leader.find_table(rt)->_number == 2U);
    BOOST_TEST(c.leader.table_of(*c.leader.find_subnet(sn))->_id == v._main_table_id);

    const auto a = id();
    BOOST_TEST(c.run(ec2::associate_route_table_command{k_account, a, rt, sn}).ok());
    BOOST_TEST(c.leader.table_of(*c.leader.find_subnet(sn))->_id == rt);
    BOOST_TEST(c.run(ec2::associate_route_table_command{k_account, id(), rt, sn})._code ==
               "Resource.AlreadyAssociated");
    BOOST_TEST(c.run(ec2::delete_route_table_command{k_account, rt})._code ==
               "DependencyViolation");
    BOOST_TEST(c.run(ec2::delete_route_table_command{k_account, v._main_table_id})._code ==
               "DependencyViolation");
    BOOST_TEST(
        c.run(ec2::disassociate_route_table_command{k_account, v._main_association_id})._code ==
        "InvalidParameterValue");

    // Moving the main association moves the main flag.
    const auto new_main = id();
    BOOST_TEST(c.run(ec2::replace_route_table_association_command{k_account, v._main_association_id,
                                                                  new_main, rt})
                   .ok());
    BOOST_TEST(c.leader.find_table(rt)->_main);
    BOOST_TEST(!c.leader.find_table(v._main_table_id)->_main);
    BOOST_TEST(c.leader.find_vpc(v._vpc_id)->_main_association_id == new_main);

    // A subnet association moves under a new ID.
    const auto moved = id();
    BOOST_TEST(
        c.run(ec2::replace_route_table_association_command{k_account, a, moved, v._main_table_id})
            .ok());
    BOOST_TEST(c.leader.association_of(sn)->_id == moved);
    BOOST_TEST(c.run(ec2::disassociate_route_table_command{k_account, moved}).ok());
    BOOST_TEST(c.run(ec2::delete_route_table_command{k_account, v._main_table_id}).ok());
    // The freed number is reused.
    const auto rt3 = id();
    BOOST_TEST(c.run(ec2::create_route_table_command{k_account, rt3, v._vpc_id, {}}).ok());
    BOOST_TEST(c.leader.find_table(rt3)->_number == 1U);

    // Deleting a VPC waits for its subnets and extra tables.
    BOOST_TEST(c.run(ec2::delete_vpc_command{k_account, v._vpc_id})._code == "DependencyViolation");
}

BOOST_AUTO_TEST_CASE(a_vpc_holds_at_most_200_tables) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    for (std::size_t i = 1; i < ec2::k_max_vpc_route_tables; ++i) {
        BOOST_REQUIRE(c.run(ec2::create_route_table_command{k_account, id(), v._vpc_id, {}}).ok());
    }
    BOOST_TEST(c.run(ec2::create_route_table_command{k_account, id(), v._vpc_id, {}})._code ==
               "RouteTableLimitExceeded");
}

BOOST_AUTO_TEST_CASE(routes_target_interfaces_and_go_blackhole_on_detach) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const auto sn = make_subnet(c, id, v._vpc_id, {ip(10, 0, 0, 0), 24});
    auto [nic, made] = make_interface(c, id, sn);
    BOOST_REQUIRE(made.ok());
    const auto t = v._main_table_id;

    BOOST_TEST(c.run(route(t, ip(10, 0, 0, 0), 16, nic))._code ==
               "InvalidParameterValue");  // local
    BOOST_TEST(c.run(route(t, ip(10, 0, 0, 1), 24, nic))._code ==
               "InvalidParameterValue");                         // host bits
    BOOST_TEST(c.run(route(t, 0, 0, nic)).ok());                 // default route
    BOOST_TEST(c.run(route(t, ip(10, 0, 5, 0), 24, nic)).ok());  // middlebox, inside the block
    BOOST_TEST(c.run(route(t, 0, 0, nic))._duplicate);           // retried proposal
    BOOST_TEST(c.run(route(t, 0, 0, 999))._code == "InvalidNetworkInterfaceID.NotFound");
    auto [nic2, made2] = make_interface(c, id, sn);
    BOOST_TEST(c.run(route(t, 0, 0, nic2))._code == "RouteAlreadyExists");
    auto rep = route(t, 0, 0, nic2);
    rep._replace = true;
    BOOST_TEST(c.run(rep).ok());
    rep._prefix = v4route(ip(192, 168, 0, 0));
    rep._length = 16;
    BOOST_TEST(c.run(rep)._code == "InvalidRoute.NotFound");

    // A detached target is a blackhole; attaching it makes it active.
    const auto& routes = c.leader.find_table(t)->_routes;
    const auto def = std::ranges::find_if(routes, [](const auto& r) { return r._length == 0; });
    BOOST_REQUIRE(def != routes.end());
    BOOST_TEST(!c.leader.route_active(*def));
    auto [att, r] = attach(c, id, nic2, 500, 77);
    BOOST_TEST(r.ok());
    BOOST_TEST(c.leader.route_active(*std::ranges::find_if(
        c.leader.find_table(t)->_routes, [](const auto& x) { return x._length == 0; })));
    BOOST_TEST(c.run(ec2::detach_interface_command{k_account, att}).ok());
    BOOST_TEST(!c.leader.route_active(*std::ranges::find_if(
        c.leader.find_table(t)->_routes, [](const auto& x) { return x._length == 0; })));

    // InstanceId: the instance's one interface in the VPC.
    attach(c, id, nic, 600, 77);
    auto by_instance = route(t, ip(172, 16, 0, 0), 12, 0);
    by_instance._instance_id = 600;
    const auto res = c.run(by_instance);
    BOOST_TEST(res.ok());
    BOOST_TEST(res._interface_id == nic);
    attach(c, id, nic2, 600, 77, 1);
    by_instance._prefix = v4route(ip(172, 32, 0, 0));
    BOOST_TEST(c.run(by_instance)._code == "InvalidInstanceID");

    ec2::delete_route_command del{k_account, t, 4, v4route(ip(10, 0, 0, 0)), 16};
    BOOST_TEST(c.run(del)._code == "InvalidParameterValue");
    del._prefix = v4route(ip(10, 0, 5, 0));
    del._length = 24;
    BOOST_TEST(c.run(del).ok());
    BOOST_TEST(c.run(del)._code == "InvalidRoute.NotFound");
}

BOOST_AUTO_TEST_CASE(route_limits_per_table_and_per_vpc) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const auto sn = make_subnet(c, id, v._vpc_id, {ip(10, 0, 0, 0), 24});
    auto [nic, made] = make_interface(c, id, sn);
    // 1,000 interface routes in one table.
    for (unsigned i = 0; i < ec2::k_max_table_nic_routes; ++i) {
        BOOST_REQUIRE(c.run(route(v._main_table_id, ip(100, i / 256, i % 256, 0), 24, nic)).ok());
    }
    BOOST_TEST(c.run(route(v._main_table_id, ip(101, 0, 0, 0), 24, nic))._code ==
               "RouteLimitExceeded");
    // 4,096 across the VPC: three more full tables bring it to 4,004 routes
    // (4 tables x 1,001), then 92 more fit in a fifth.
    std::vector<std::uint64_t> tables;
    for (int t = 0; t < 4; ++t) {
        tables.push_back(id());
        BOOST_REQUIRE(
            c.run(ec2::create_route_table_command{k_account, tables.back(), v._vpc_id, {}}).ok());
    }
    for (int t = 0; t < 3; ++t) {
        for (unsigned i = 0; i < ec2::k_max_table_nic_routes; ++i) {
            BOOST_REQUIRE(c.run(route(tables.at(t), ip(100, i / 256, i % 256, 0), 24, nic)).ok());
        }
    }
    // 4 x 1,001 + 1 local in the fifth table = 4,005.
    for (unsigned i = 0; i < 91; ++i) {
        BOOST_REQUIRE(c.run(route(tables.at(3), ip(100, 0, i, 0), 24, nic)).ok());
    }
    BOOST_TEST(c.run(route(tables.at(3), ip(100, 1, 0, 0), 24, nic))._code == "RouteLimitExceeded");
    BOOST_TEST(c.run(ec2::create_route_table_command{k_account, id(), v._vpc_id, {}})._code ==
               "RouteLimitExceeded");
    BOOST_TEST(c.run(ec2::associate_vpc_cidr_command{
                         k_account, v._vpc_id, id(), {ip(10, 1, 0, 0), 16}, std::nullopt})
                   ._code == "RouteLimitExceeded");
}

BOOST_AUTO_TEST_CASE(attachments_drive_members_versions_and_convergence) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const auto sn = make_subnet(c, id, v._vpc_id, {ip(10, 0, 0, 0), 24});
    auto [a, ra] = make_interface(c, id, sn);
    auto [b, rb] = make_interface(c, id, sn);
    const auto* rec = c.leader.find_vpc(v._vpc_id);
    BOOST_TEST(rec->_map_version == 1U);
    BOOST_TEST(c.leader.members(*rec).empty());
    BOOST_TEST(c.leader.converged(*rec));

    auto [att_a, r1] = attach(c, id, a, 500, 7);
    BOOST_TEST(r1._map_version == 2U);
    BOOST_TEST((r1._servers == std::vector<std::uint64_t>{7}));
    auto [att_b, r2] = attach(c, id, b, 501, 8);
    BOOST_TEST((r2._servers == std::vector<std::uint64_t>{7, 8}));
    BOOST_TEST(attach(c, id, a, 502, 9).second._code == "InvalidNetworkInterface.InUse");
    BOOST_TEST(c.run(ec2::delete_interface_command{k_account, a})._code ==
               "InvalidNetworkInterface.InUse");
    BOOST_TEST(c.run(ec2::delete_subnet_command{k_account, sn})._code == "DependencyViolation");

    BOOST_TEST(!c.leader.converged(*rec));
    c.run(ec2::map_applied_command{v._vpc_id, 7, 3});
    BOOST_TEST(!c.leader.converged(*rec));
    c.run(ec2::map_applied_command{v._vpc_id, 8, 2});  // an older version
    BOOST_TEST(!c.leader.converged(*rec));
    c.run(ec2::map_applied_command{v._vpc_id, 8, 3});
    BOOST_TEST(c.leader.converged(*rec));

    // A source/destination check change of an attached interface is a map change.
    const auto r3 = c.run(ec2::modify_interface_command{k_account, a, false, std::nullopt});
    BOOST_TEST(r3._map_version == 4U);
    BOOST_TEST(!c.leader.converged(*rec));
    // Detaching reports the server that left, which no longer counts.
    const auto r4 = c.run(ec2::detach_interface_command{k_account, att_b});
    BOOST_TEST((r4._servers == std::vector<std::uint64_t>{7, 8}));
    BOOST_TEST((c.leader.members(*rec) == std::vector<std::uint64_t>{7}));
    c.run(ec2::map_applied_command{v._vpc_id, 7, 5});
    BOOST_TEST(c.leader.converged(*rec));
    BOOST_TEST(c.run(ec2::detach_interface_command{k_account, att_b})._code ==
               "InvalidAttachmentID.NotFound");
}

BOOST_AUTO_TEST_CASE(tags_apply_to_the_groups_resources) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4096, {ip(10, 0, 0, 0), 16});
    const std::string text = "vpc-0" + std::string(15, '0') + std::to_string(v._vpc_id);
    BOOST_TEST(
        c.run(ec2::tag_resource_command{k_account, text, {{"Name", std::string("a")}}, false})
            .ok());
    BOOST_TEST(c.leader.find_vpc(v._vpc_id)->_tags.at("Name") == "a");
    BOOST_TEST(
        c.run(ec2::tag_resource_command{k_account, text, {{"Name", std::nullopt}}, true}).ok());
    BOOST_TEST(c.leader.find_vpc(v._vpc_id)->_tags.empty());
    BOOST_TEST(c.run(ec2::tag_resource_command{"999999999999", text, {{"k", std::nullopt}}, false})
                   ._code == "InvalidID");
}

// Random command sequences, with leader changes and snapshots in between.
// After every step: replicas agree (checked by change_leader), versions
// never go back, no address is reserved or held twice, free counts match
// the bitmaps, every table has one local route per block, and every
// association names a live table and subnet of one VPC.
BOOST_AUTO_TEST_CASE(random_sequences_keep_the_invariants_across_leader_changes) {
    for (std::uint32_t seed = 1; seed <= 20; ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            std::mt19937 rng(seed);
            cluster c;
            ids id;
            std::vector<std::uint64_t> vpcs;
            std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> last_versions;
            const auto pick = [&rng](const auto& m) {
                auto it = m.begin();
                std::advance(it, std::uniform_int_distribution<std::size_t>(0, m.size() - 1)(rng));
                return it->first;
            };
            for (int step = 0; step < 400; ++step) {
                const auto& sm = c.leader;
                const auto roll = std::uniform_int_distribution<int>(0, 19)(rng);
                if ((roll == 0 && sm.vpcs().size() < 3) || sm.vpcs().empty()) {
                    make_vpc(c, id, 4096 + static_cast<std::uint32_t>(id.next),
                             {ip(10, static_cast<unsigned>(rng() % 200), 0, 0), 16});
                } else if (roll == 1 || roll == 16) {
                    const auto v = pick(sm.vpcs());
                    c.run(ec2::create_subnet_command{
                        k_account,
                        id(),
                        v,
                        "us-east-1a",
                        {static_cast<std::uint32_t>(sm.vpcs().at(v)._ipv4[0]._cidr._prefix +
                                                    ((rng() % 16) << 8U)),
                         static_cast<std::uint8_t>(24 + rng() % 5)},
                        std::nullopt,
                        false,
                        {}});
                } else if ((roll == 2 || roll == 17) && !sm.subnets().empty()) {
                    c.run(ec2::create_interface_command{k_account,
                                                        id(),
                                                        pick(sm.subnets()),
                                                        0x024b59000000ULL + id.next,
                                                        "",
                                                        {},
                                                        static_cast<std::uint32_t>(rng() % 3)});
                } else if ((roll == 3 || roll == 18 || roll == 19) && !sm.interfaces().empty()) {
                    attach(c, id, pick(sm.interfaces()), 1000 + rng() % 5, 1 + rng() % 4,
                           static_cast<std::uint32_t>(rng() % 2));
                } else if (roll == 4 && !sm.interfaces().empty()) {
                    const auto& i = sm.interfaces().at(pick(sm.interfaces()));
                    if (i._attachment) {
                        c.run(ec2::detach_interface_command{k_account,
                                                            i._attachment->_attachment_id});
                    }
                } else if (roll == 5 && !sm.interfaces().empty()) {
                    c.run(ec2::delete_interface_command{k_account, pick(sm.interfaces())});
                } else if (roll == 6 && rng() % 3 == 0 && !sm.subnets().empty()) {
                    c.run(ec2::delete_subnet_command{k_account, pick(sm.subnets())});
                } else if (roll == 7) {
                    c.run(ec2::create_route_table_command{k_account, id(), pick(sm.vpcs()), {}});
                } else if (roll == 8 && !sm.tables().empty() && !sm.subnets().empty()) {
                    c.run(ec2::associate_route_table_command{k_account, id(), pick(sm.tables()),
                                                             pick(sm.subnets())});
                } else if (roll == 9 && !sm.tables().empty() && !sm.interfaces().empty()) {
                    c.run(route(pick(sm.tables()), ip(172, 16, static_cast<unsigned>(rng() % 8), 0),
                                24, pick(sm.interfaces())));
                } else if (roll == 10 && !sm.tables().empty()) {
                    c.run(ec2::delete_route_table_command{k_account, pick(sm.tables())});
                } else if (roll == 11) {
                    const auto v = pick(sm.vpcs());
                    c.run(ec2::associate_vpc_cidr_command{
                        k_account,
                        v,
                        id(),
                        {ip(100, static_cast<unsigned>(rng() % 64), 0, 0), 16},
                        std::nullopt});
                } else if (roll == 12 && !sm.associations().empty()) {
                    c.run(
                        ec2::disassociate_route_table_command{k_account, pick(sm.associations())});
                } else if (roll == 13) {
                    const auto v = pick(sm.vpcs());
                    for (const auto s : c.leader.members(sm.vpcs().at(v))) {
                        c.run(ec2::map_applied_command{v, s, sm.vpcs().at(v)._map_version});
                    }
                } else if (roll == 14 && rng() % 4 == 0) {
                    c.run(ec2::delete_vpc_command{k_account, pick(sm.vpcs())});
                } else if (roll == 15) {
                    if (rng() % 2 == 0) {
                        c.take_snapshot();
                    }
                    c.change_leader();
                }
                // Invariants.
                for (const auto& [vid, v] : c.leader.vpcs()) {
                    auto& last = last_versions[vid];
                    BOOST_REQUIRE(v._config_version >= last.first);
                    BOOST_REQUIRE(v._map_version >= last.second);
                    last = {v._config_version, v._map_version};
                    std::set<std::uint32_t> addrs;
                    for (const auto nid : v._interfaces) {
                        const auto& i = c.leader.interfaces().at(nid);
                        const auto& s = c.leader.subnets().at(i._subnet_id);
                        for (const auto a : i._ipv4) {
                            BOOST_REQUIRE(addrs.insert(a).second);
                            BOOST_REQUIRE(kythira::ec2::network_detail::inside4(a, s._cidr));
                            BOOST_REQUIRE(!s.reserved4(a - s._cidr._prefix));
                            BOOST_REQUIRE(s.used4(a - s._cidr._prefix));
                        }
                    }
                    for (const auto tid : v._tables) {
                        const auto& t = c.leader.tables().at(tid);
                        const auto locals = std::ranges::count_if(t._routes, [](const auto& r) {
                            return r._target == ec2::route_target::local;
                        });
                        BOOST_REQUIRE(static_cast<std::size_t>(locals) == v._ipv4.size());
                        BOOST_REQUIRE(std::ranges::is_sorted(t._routes, ec2::route_key_less));
                    }
                    BOOST_REQUIRE(c.leader.tables().at(v._main_table_id)._main);
                }
                for (const auto& [sid, s] : c.leader.subnets()) {
                    std::uint32_t free = 0;
                    for (std::uint32_t o = 0; o < s.size4(); ++o) {
                        free += s.used4(o) ? 0 : 1;
                    }
                    BOOST_REQUIRE(free == s._free4);
                }
                for (const auto& [aid, a] : c.leader.associations()) {
                    const auto* t = c.leader.find_table(a._table_id);
                    const auto* s = c.leader.find_subnet(a._subnet_id);
                    BOOST_REQUIRE(t != nullptr);
                    BOOST_REQUIRE(s != nullptr);
                    BOOST_REQUIRE(t->_vpc_id == s->_vpc_id);
                }
            }
            c.take_snapshot();
            c.change_leader();
            std::size_t attached = 0;
            std::size_t routes = 0;
            for (const auto& [_, i] : c.leader.interfaces()) {
                attached += i._attachment ? 1 : 0;
            }
            for (const auto& [_, t] : c.leader.tables()) {
                routes += t._routes.size();
            }
            BOOST_TEST_MESSAGE("seed " << seed << ": " << c.leader.vpcs().size() << " vpcs, "
                                       << c.leader.subnets().size() << " subnets, "
                                       << c.leader.interfaces().size() << " interfaces ("
                                       << attached << " attached), " << routes << " routes, "
                                       << c.leader.associations().size() << " associations");
        }
    }
}

BOOST_AUTO_TEST_CASE(routes_to_gateways_go_blackhole_when_the_gateway_goes) {
    cluster c;
    ids id;
    const auto v = make_vpc(c, id, 4100, {ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 4}));
    const auto igw = id();
    const auto config = [&] { return c.leader.vpcs().at(v._vpc_id)._config_version; };
    const auto before = config();
    BOOST_TEST(c.run(ec2::attach_internet_gateway_command{k_account, v._vpc_id, igw}).ok());
    BOOST_TEST(config() > before);
    // A retried attach changes nothing; a second gateway is refused.
    const auto attached = config();
    BOOST_TEST(c.run(ec2::attach_internet_gateway_command{k_account, v._vpc_id, igw}).ok());
    BOOST_TEST(config() == attached);
    BOOST_TEST(c.run(ec2::attach_internet_gateway_command{k_account, v._vpc_id, id()})._code ==
               "Resource.AlreadyAssociated");
    // Routes: any destination to the internet gateway, IPv6 only to the
    // egress-only one; a gateway that is not the VPC's is refused.
    auto to_igw = route(v._main_table_id, 0, 0, 0);
    to_igw._gateway_kind = ec2::route_target::internet_gateway;
    to_igw._gateway_id = igw;
    BOOST_TEST(c.run(to_igw).ok());
    auto elsewhere = route(v._main_table_id, ip(1, 0, 0, 0), 8, 0);
    elsewhere._gateway_kind = ec2::route_target::internet_gateway;
    elsewhere._gateway_id = igw + 100;
    BOOST_TEST(c.run(elsewhere)._code == "InvalidParameterValue");
    const auto eigw = id();
    BOOST_TEST(c.run(ec2::create_egress_gateway_command{k_account, v._vpc_id, eigw, {}}).ok());
    BOOST_TEST(c.run(ec2::create_egress_gateway_command{k_account, v._vpc_id, id(), {}})._code ==
               "Resource.AlreadyAssociated");
    auto to_eigw = route(v._main_table_id, 0, 0, 0);
    to_eigw._family = 6;
    to_eigw._prefix = {};
    to_eigw._gateway_kind = ec2::route_target::egress_only_internet_gateway;
    to_eigw._gateway_id = eigw;
    BOOST_TEST(c.run(to_eigw).ok());
    auto eigw4 = to_eigw;
    eigw4._family = 4;
    eigw4._prefix = v4route(ip(8, 0, 0, 0));
    eigw4._length = 8;
    BOOST_TEST(c.run(eigw4)._code == "InvalidParameterValue");
    BOOST_TEST(c.run(ec2::tag_resource_command{
                         k_account,
                         ec2::render_id(ec2::id_kind::egress_only_internet_gateway, eigw),
                         {{"k", std::string("v")}},
                         false})
                   .ok());
    const auto state = [&](std::uint8_t family) {
        const auto& vpc = c.leader.vpcs().at(v._vpc_id);
        for (const auto& r : c.leader.tables().at(v._main_table_id)._routes) {
            if (r._family == family && r._length == 0) {
                return c.leader.route_active(r, vpc);
            }
        }
        BOOST_FAIL("no default route");
        return false;
    };
    BOOST_TEST(state(4));
    BOOST_TEST(state(6));
    c.take_snapshot();
    c.change_leader();
    BOOST_TEST(c.leader.find_egress_gateway(eigw)->_tags.at("k") == "v");
    // The VPC cannot go while either gateway is there.
    BOOST_TEST(c.run(ec2::delete_vpc_command{k_account, v._vpc_id})._code == "DependencyViolation");
    BOOST_TEST(c.run(ec2::detach_internet_gateway_command{k_account, v._vpc_id, igw + 1})._code ==
               "Gateway.NotAttached");
    BOOST_TEST(c.run(ec2::detach_internet_gateway_command{k_account, v._vpc_id, igw}).ok());
    BOOST_TEST(c.run(ec2::delete_egress_gateway_command{k_account, eigw}).ok());
    BOOST_TEST(c.run(ec2::delete_egress_gateway_command{k_account, eigw})._code ==
               "InvalidEgressOnlyInternetGatewayId.NotFound");
    BOOST_TEST(!state(4));
    BOOST_TEST(!state(6));
    c.change_leader();
    // Attaching the same gateway again brings its routes back.
    BOOST_TEST(c.run(ec2::attach_internet_gateway_command{k_account, v._vpc_id, igw}).ok());
    BOOST_TEST(state(4));
    BOOST_TEST(c.run(ec2::detach_internet_gateway_command{k_account, v._vpc_id, igw}).ok());
    BOOST_TEST(c.run(ec2::delete_vpc_command{k_account, v._vpc_id}).ok());
}

BOOST_AUTO_TEST_CASE(a_route_command_from_before_gateways_targets_an_interface) {
    auto r = route(9, 0, 0, 12);
    auto bytes = ec2::encode_command(r);
    bytes.resize(bytes.size() - 9);  // no kind and gateway ID
    const auto back = std::get<ec2::put_route_command>(ec2::decode_network_command(bytes));
    BOOST_TEST((back._gateway_kind == ec2::route_target::network_interface));
    BOOST_TEST(back._interface_id == 12U);
}
