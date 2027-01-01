// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The frames a VPC's member servers get (`.kiro/specs/ec2-compatible-api/`
// task 10, Requirements 11.7, 11.9 and 11.10), checked against
// antikythera's own codecs: `VpcConfig` and `MapUpdate` built from the
// network group decode back to what the group holds; a VPC at every
// bound (five blocks, 200 subnets, 200 tables, 4,096 routes; 4,096
// attached interfaces) encodes; the config key sorts before the map key;
// a route to a detached interface stays in the config while the interface
// leaves the map (so antikythera drops its traffic, `blackhole`); each
// server's `SecurityPolicy` (task 17b) carries exactly the groups with a
// local member, every member of the VPC and its own tracking, and sorts
// between the config and the map; and every state a random command
// sequence reaches encodes for every member.

#define BOOST_TEST_MODULE ec2_network_frames_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_network_frames.hpp>

#include "proto/map_update.hpp"
#include "proto/security_policy.hpp"
#include "proto/vpc_config.hpp"

#include <cstdint>
#include <random>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;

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

auto bytes4(std::uint32_t a) -> p::Ipv4Address {
    return {static_cast<std::byte>(a >> 24U), static_cast<std::byte>(a >> 16U),
            static_cast<std::byte>(a >> 8U), static_cast<std::byte>(a)};
}

const std::string k_account = "111122223333";
constexpr std::uint16_t k_key = 3;

struct net {
    ec2::network_state_machine sm{};
    std::uint64_t next_id = 1;
    std::uint64_t index = 0;

    auto id() -> std::uint64_t { return next_id++; }
    auto run(const ec2::network_command& c) -> ec2::network_result {
        return ec2::decode_network_result(sm.apply(ec2::encode_command(c), ++index));
    }
    auto must(const ec2::network_command& c) -> ec2::network_result {
        auto r = run(c);
        BOOST_REQUIRE_MESSAGE(r.ok(), r._code + ": " + r._message);
        return r;
    }
    auto vpc(ec2::ipv4_cidr cidr, std::optional<ec2::ipv6_address> six = std::nullopt)
        -> ec2::create_vpc_command {
        ec2::create_vpc_command v{k_account, id(), static_cast<std::uint32_t>(4096 + next_id), id(),
                                  cidr};
        if (six) {
            v._ipv6 = ec2::ipv6_block{id(), *six};
        }
        v._main_table_id = id();
        v._main_association_id = id();
        must(v);
        return v;
    }
    auto subnet(std::uint64_t vpc, ec2::ipv4_cidr cidr) -> std::uint64_t {
        const auto s = id();
        must(ec2::create_subnet_command{k_account, s, vpc, "us-east-1a", cidr});
        return s;
    }
    auto interface(std::uint64_t subnet, std::uint32_t extra = 0) -> std::uint64_t {
        const auto n = id();
        must(ec2::create_interface_command{
            k_account, n, subnet, 0x02'4b'59'00'00'00ULL + n, "", {}, extra});
        return n;
    }
    auto attach(std::uint64_t nic, std::uint64_t instance, std::uint64_t server) -> std::uint64_t {
        ec2::attach_interface_command a;
        a._account = k_account;
        a._interface_id = nic;
        a._attachment = {
            id(), instance, server,
            v6({0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                static_cast<std::uint8_t>(server >> 8U), static_cast<std::uint8_t>(server)})};
        must(a);
        return a._attachment._attachment_id;
    }
    auto route(std::uint64_t table, std::uint32_t prefix, std::uint8_t length, std::uint64_t nic)
        -> ec2::network_result {
        ec2::put_route_command r;
        r._account = k_account;
        r._table_id = table;
        r._prefix = v4route(prefix);
        r._length = length;
        r._interface_id = nic;
        return run(r);
    }
    [[nodiscard]] auto rec(std::uint64_t vpc) const -> const ec2::vpc_record& {
        return *sm.find_vpc(vpc);
    }
};

auto config_of(const net& n, std::uint64_t vpc, std::uint64_t server) -> p::VpcConfigFrame {
    const auto bytes = ec2::encode_vpc_config_for(n.sm, n.rec(vpc), server, k_key, {});
    BOOST_REQUIRE(bytes.has_value());
    auto f = p::decode_vpc_config(*bytes);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

auto map_of(const net& n, std::uint64_t vpc, std::uint64_t server) -> p::MapUpdate {
    const auto bytes = ec2::encode_map_update_for(n.sm, n.rec(vpc), server, k_key);
    BOOST_REQUIRE(bytes.has_value());
    auto m = p::decode_map_update(*bytes);
    BOOST_REQUIRE(m.has_value());
    return *m;
}

auto policy_of(const net& n, std::uint64_t vpc, std::uint64_t server) -> p::SecurityPolicy {
    const auto bytes = ec2::encode_security_policy_for(n.sm, n.rec(vpc), server, k_key);
    BOOST_REQUIRE(bytes.has_value());
    auto f = p::decode_security_policy(*bytes);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

auto tcp_rule(std::uint64_t id, std::uint16_t port, std::uint32_t prefix, std::uint8_t length)
    -> ec2::security_group_rule {
    ec2::security_group_rule r;
    r._id = id;
    r._protocol = ec2::k_protocol_tcp;
    r._from = port;
    r._to = port;
    r._prefix = v4route(prefix);
    r._length = length;
    return r;
}

}  // namespace

BOOST_AUTO_TEST_CASE(frames_decode_to_what_the_group_holds) {
    net n;
    const auto v = n.vpc({ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 1, 0}));
    // Secondaries in association order 10.9 then 10.3: the frame sorts them.
    n.must(ec2::associate_vpc_cidr_command{k_account, v._vpc_id, n.id(), {ip(10, 9, 0, 0), 16}});
    n.must(ec2::associate_vpc_cidr_command{k_account, v._vpc_id, n.id(), {ip(10, 3, 0, 0), 16}});
    BOOST_TEST(!ec2::encode_vpc_config_for(n.sm, n.rec(v._vpc_id), 7, k_key, {}).has_value());
    const auto a = n.subnet(v._vpc_id, {ip(10, 0, 1, 0), 24});
    const auto b = n.subnet(v._vpc_id, {ip(10, 9, 0, 0), 20});
    n.must(ec2::associate_subnet_cidr_command{k_account, b, n.id(),
                                              v6({0xfd, 0x4b, 0x59, 0, 0, 1, 0, 2})});
    const auto rt = n.id();
    n.must(ec2::create_route_table_command{k_account, rt, v._vpc_id});
    n.must(ec2::associate_route_table_command{k_account, n.id(), rt, b});
    const auto nic = n.interface(a, 1);
    const auto nic_b = n.interface(b);
    BOOST_TEST(n.route(rt, 0, 0, nic).ok());
    n.attach(nic, 900, 7);
    n.attach(nic_b, 901, 8);
    n.must(ec2::modify_interface_command{k_account, nic, false});

    const auto f = config_of(n, v._vpc_id, 7);
    BOOST_TEST(f.server_id == 7U);
    BOOST_TEST(f.key_id == k_key);
    BOOST_TEST(f.vni == v._vni);
    BOOST_TEST(f.config_version == n.rec(v._vpc_id)._config_version);
    BOOST_REQUIRE(f.ipv4_blocks.size() == 3U);
    BOOST_TEST((f.ipv4_blocks[0].prefix == bytes4(ip(10, 0, 0, 0))));
    BOOST_TEST((f.ipv4_blocks[1].prefix == bytes4(ip(10, 3, 0, 0))));
    BOOST_TEST((f.ipv4_blocks[2].prefix == bytes4(ip(10, 9, 0, 0))));
    BOOST_TEST(f.ipv6_block.has_value());
    BOOST_REQUIRE(f.dns4.size() == 1U);
    BOOST_TEST((f.dns4[0] == bytes4(ip(10, 0, 0, 2))));
    BOOST_TEST(f.domain == "ec2.internal");
    BOOST_REQUIRE(f.subnets.size() == 2U);
    BOOST_TEST(f.subnets[0].subnet_id == a);
    BOOST_TEST(f.subnets[0].table == 1U);  // main, no association
    BOOST_TEST(f.subnets[1].table == n.sm.find_table(rt)->_number);
    BOOST_TEST(f.subnets[1].ipv6_prefix.has_value());
    BOOST_REQUIRE(f.tables.size() == 2U);
    BOOST_TEST(f.tables[0].main);
    BOOST_TEST(f.tables[0].routes.size() == 4U);  // three IPv4 locals and the IPv6 one
    BOOST_TEST(f.tables[1].routes.size() == 5U);  // and the default route
    BOOST_TEST((f.tables[1].routes[0].kind == p::RouteKind::nic));
    BOOST_TEST(f.tables[1].routes[0].target_nic == nic);

    const auto m = map_of(n, v._vpc_id, 8);
    BOOST_TEST(m.server_id == 8U);
    BOOST_TEST(m.map_version == n.rec(v._vpc_id)._map_version);
    BOOST_REQUIRE(m.entries.size() == 2U);
    BOOST_TEST(m.entries[0].nic_id == nic);
    BOOST_TEST(!m.entries[0].source_dest_check);
    BOOST_TEST(m.entries[0].subnet_id == a);
    BOOST_TEST(m.entries[1].subnet_id == b);
    BOOST_TEST(m.ipv4.size() == 3U);
}

BOOST_AUTO_TEST_CASE(the_config_key_sorts_before_the_map_key) {
    for (const std::uint32_t vni : {1U, 4096U, 99999U, 16777215U}) {
        const auto config = ec2::network_frame_key(vni, "config");
        const auto groups = ec2::network_frame_key(vni, "groups");
        const auto map = ec2::network_frame_key(vni, "map");
        BOOST_TEST((config < groups));
        BOOST_TEST((groups < map));
    }
    BOOST_TEST(ec2::default_domain("us-west-2") == "us-west-2.compute.internal");
}

BOOST_AUTO_TEST_CASE(a_detached_target_stays_routed_but_leaves_the_map) {
    net n;
    const auto v = n.vpc({ip(10, 0, 0, 0), 16});
    const auto s = n.subnet(v._vpc_id, {ip(10, 0, 0, 0), 24});
    const auto appliance = n.interface(s);
    const auto other = n.interface(s);
    BOOST_TEST(n.route(v._main_table_id, 0, 0, appliance).ok());
    const auto att = n.attach(appliance, 900, 7);
    n.attach(other, 901, 7);
    BOOST_TEST(map_of(n, v._vpc_id, 7).entries.size() == 2U);
    n.must(ec2::detach_interface_command{k_account, att});
    const auto f = config_of(n, v._vpc_id, 7);
    BOOST_TEST(f.tables[0].routes.size() == 2U);
    const auto m = map_of(n, v._vpc_id, 7);
    BOOST_REQUIRE(m.entries.size() == 1U);
    BOOST_TEST(m.entries[0].nic_id == other);
    BOOST_TEST(!n.sm.route_active(n.sm.find_table(v._main_table_id)->_routes.front()));
    n.attach(appliance, 900, 7);
    BOOST_TEST(n.sm.route_active(n.sm.find_table(v._main_table_id)->_routes.front()));
    BOOST_TEST(map_of(n, v._vpc_id, 7).entries.size() == 2U);
}

BOOST_AUTO_TEST_CASE(a_vpc_at_every_bound_encodes) {
    net n;
    const auto v = n.vpc({ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 1, 0}));
    for (unsigned b = 1; b < ec2::k_max_vpc_ipv4_blocks; ++b) {
        n.must(
            ec2::associate_vpc_cidr_command{k_account, v._vpc_id, n.id(), {ip(10, b, 0, 0), 16}});
    }
    std::vector<std::uint64_t> subnets;
    for (unsigned i = 0; i < ec2::k_max_vpc_subnets; ++i) {
        subnets.push_back(n.subnet(v._vpc_id, {ip(10, i / 64, (i % 64) * 4, 0), 22}));
    }
    std::vector<std::uint64_t> tables{v._main_table_id};
    for (std::size_t t = 1; t < ec2::k_max_vpc_route_tables; ++t) {
        tables.push_back(n.id());
        n.must(ec2::create_route_table_command{k_account, tables.back(), v._vpc_id});
    }
    // 4,096 interfaces across the subnets; the first is every route's target.
    std::vector<std::uint64_t> nics;
    for (std::size_t i = 0; i < ec2::k_max_vpc_interfaces; ++i) {
        nics.push_back(n.interface(subnets.at(i % subnets.size())));
        n.attach(nics.back(), 10'000 + i, 1 + (i % 300));
    }
    // 200 tables x 6 locals = 1,200 routes; 2,896 interface routes fill 4,096.
    std::size_t total = 1200;
    for (std::size_t t = 0; total < ec2::k_max_vpc_routes; ++t) {
        for (unsigned i = 0; i < ec2::k_max_table_nic_routes && total < ec2::k_max_vpc_routes;
             ++i) {
            BOOST_REQUIRE(
                n.route(tables.at(t), ip(100, i / 256, i % 256, 0), 24, nics.front()).ok());
            ++total;
        }
    }
    BOOST_TEST(n.route(tables.back(), ip(101, 0, 0, 0), 24, nics.front())._code ==
               "RouteLimitExceeded");
    const auto f = config_of(n, v._vpc_id, 1);
    BOOST_TEST(f.ipv4_blocks.size() == ec2::k_max_vpc_ipv4_blocks);
    BOOST_TEST(f.subnets.size() == ec2::k_max_vpc_subnets);
    BOOST_TEST(f.tables.size() == ec2::k_max_vpc_route_tables);
    const auto bytes = ec2::encode_vpc_config_for(n.sm, n.rec(v._vpc_id), 1, k_key, {});
    BOOST_TEST(bytes->size() == p::vpc_config_size(5, 1, 0, 200, 200, 4096, 12));
    const auto m = map_of(n, v._vpc_id, 1);
    BOOST_TEST(m.entries.size() == ec2::k_max_vpc_interfaces);
    // One more interface is refused before it could make an unencodable map.
    BOOST_TEST(
        n.run(ec2::create_interface_command{k_account, n.id(), subnets.front(), 0x024b59ff0000})
            ._code == "NetworkInterfaceLimitExceeded");
}

// Every state a random sequence reaches encodes for every member server,
// and the frames carry the group's versions.
BOOST_AUTO_TEST_CASE(every_reachable_state_encodes) {
    for (std::uint32_t seed = 1; seed <= 10; ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            std::mt19937 rng(seed);
            net n;
            const auto v = n.vpc({ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 2, 0}));
            std::vector<std::uint64_t> subnets, tables{v._main_table_id}, nics;
            for (int step = 0; step < 300; ++step) {
                const auto roll = rng() % 10;
                if (roll == 0 || subnets.empty()) {
                    const auto s = n.id();
                    if (n.run(ec2::create_subnet_command{
                                  k_account,
                                  s,
                                  v._vpc_id,
                                  "us-east-1a",
                                  {ip(10, 0, static_cast<unsigned>(rng() % 64), 0), 24}})
                            .ok()) {
                        subnets.push_back(s);
                        if (rng() % 2 == 0) {
                            (void)n.run(ec2::associate_subnet_cidr_command{
                                k_account, s, n.id(),
                                v6({0xfd, 0x4b, 0x59, 0, 0, 2, 0,
                                    static_cast<std::uint8_t>(rng() % 256)})});
                        }
                    }
                } else if (roll <= 2) {
                    const auto nic = n.id();
                    if (n.run(ec2::create_interface_command{k_account,
                                                            nic,
                                                            subnets.at(rng() % subnets.size()),
                                                            0x02'4b'59'00'00'00ULL + nic,
                                                            "",
                                                            {},
                                                            static_cast<std::uint32_t>(rng() % 3),
                                                            {},
                                                            static_cast<std::uint32_t>(rng() % 2)})
                            .ok()) {
                        nics.push_back(nic);
                    }
                } else if (roll == 3 && !nics.empty()) {
                    ec2::attach_interface_command a;
                    a._account = k_account;
                    a._interface_id = nics.at(rng() % nics.size());
                    const auto server = 1 + rng() % 5;
                    a._attachment = {n.id(), 100 + rng() % 50, server,
                                     v6({0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                         static_cast<std::uint8_t>(server)})};
                    (void)n.run(a);
                } else if (roll == 4 && !nics.empty()) {
                    const auto* i = n.sm.find_interface(nics.at(rng() % nics.size()));
                    if (i != nullptr && i->_attachment) {
                        (void)n.run(ec2::detach_interface_command{k_account,
                                                                  i->_attachment->_attachment_id});
                    }
                } else if (roll == 5) {
                    const auto t = n.id();
                    if (n.run(ec2::create_route_table_command{k_account, t, v._vpc_id}).ok()) {
                        tables.push_back(t);
                    }
                    if (!subnets.empty()) {
                        (void)n.run(ec2::associate_route_table_command{
                            k_account, n.id(), tables.at(rng() % tables.size()),
                            subnets.at(rng() % subnets.size())});
                    }
                } else if (roll == 6 && !nics.empty()) {
                    (void)n.route(tables.at(rng() % tables.size()),
                                  ip(172, 16, static_cast<unsigned>(rng() % 32), 0), 24,
                                  nics.at(rng() % nics.size()));
                } else if (roll == 7 && !nics.empty()) {
                    (void)n.run(ec2::modify_interface_command{
                        k_account, nics.at(rng() % nics.size()), rng() % 2 == 0});
                } else if (roll == 8 && !nics.empty()) {
                    (void)n.run(
                        ec2::delete_interface_command{k_account, nics.at(rng() % nics.size())});
                } else if (roll == 9) {
                    (void)n.run(ec2::associate_vpc_cidr_command{
                        k_account,
                        v._vpc_id,
                        n.id(),
                        {ip(10, 1 + static_cast<unsigned>(rng() % 8), 0, 0), 16}});
                }
                const auto& rec = n.rec(v._vpc_id);
                for (const auto server : n.sm.members(rec)) {
                    const auto f = config_of(n, v._vpc_id, server);
                    BOOST_REQUIRE(f.config_version == rec._config_version);
                    const auto m = map_of(n, v._vpc_id, server);
                    BOOST_REQUIRE(m.map_version == rec._map_version);
                    BOOST_REQUIRE(policy_of(n, v._vpc_id, server).policy_version ==
                                  rec._policy_version);
                    // Every mapped interface's subnet is in the config.
                    for (const auto& e : m.entries) {
                        BOOST_REQUIRE(std::ranges::any_of(
                            f.subnets, [&](const auto& s) { return s.subnet_id == e.subnet_id; }));
                    }
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(each_server_gets_the_groups_of_its_interfaces) {
    net n;
    auto v = ec2::create_vpc_command{k_account, n.id(), 7000, n.id(), {ip(10, 0, 0, 0), 16}};
    v._ipv6 = ec2::ipv6_block{n.id(), v6({0xfd, 0x4b, 0x59, 0, 0, 3, 0})};
    v._main_table_id = n.id();
    v._main_association_id = n.id();
    v._default_group_id = n.id();
    v._default_rule_ids = {n.id(), n.id(), n.id()};
    n.must(v);
    const auto subnet = n.subnet(v._vpc_id, {ip(10, 0, 1, 0), 24});
    const auto group = [&](std::string name) {
        ec2::create_security_group_command c;
        c._account = k_account;
        c._group_id = n.id();
        c._vpc_id = v._vpc_id;
        c._name = std::move(name);
        c._description = "test";
        c._egress_rule_id = n.id();
        n.must(c);
        return c._group_id;
    };
    const auto web = group("web");
    const auto db = group("db");
    auto icmp = tcp_rule(n.id(), 0, 0, 0);
    icmp._protocol = ec2::k_protocol_icmp;
    icmp._from = 8;
    icmp._to = -1;
    auto from_web = tcp_rule(n.id(), 5432, 0, 0);
    from_web._family = ec2::k_peer_group;
    from_web._prefix = {};
    from_web._peer_group = web;
    n.must(ec2::authorize_rules_command{
        k_account, web, {tcp_rule(n.id(), 443, ip(10, 1, 0, 0), 16), icmp}, {}});
    n.must(ec2::authorize_rules_command{k_account, db, {from_web}, {}});
    // One interface of each group, on servers 1 and 2; a third in the
    // default group, detached.
    const auto make = [&](std::vector<std::uint64_t> groups) {
        ec2::create_interface_command c{
            k_account, n.id(), subnet, 0x02'4b'59'00'10'00ULL + n.next_id, "", {}, 0};
        c._groups = std::move(groups);
        n.must(c);
        return c._interface_id;
    };
    const auto a = make({web});
    const auto b = make({db});
    const auto c = make({});
    auto* rec = n.sm.find_interface(a);
    BOOST_REQUIRE(rec != nullptr);
    n.attach(a, 100, 1);
    n.attach(b, 101, 2);
    {
        ec2::set_interface_groups_command t;
        t._account = k_account;
        t._interface_id = a;
        t._tracking = ec2::connection_tracking{600, 120, 45};
        n.must(t);
    }
    const auto one = policy_of(n, v._vpc_id, 1);
    BOOST_TEST(one.server_id == 1U);
    BOOST_TEST(one.vni == 7000U);
    BOOST_TEST(one.policy_version == n.rec(v._vpc_id)._policy_version);
    BOOST_REQUIRE(one.groups.size() == 1U);
    BOOST_TEST(one.groups.front().group_id == web);
    // 443 from 10.1/16 and ICMP echo (any code) in; all protocols out.
    const auto& in = one.groups.front().inbound;
    BOOST_REQUIRE(in.size() == 2U);
    BOOST_TEST(in.at(0).protocol == p::security_protocol_icmp);
    BOOST_TEST(in.at(0).from == 8U);
    BOOST_TEST(in.at(0).to == p::security_icmp_any);
    BOOST_TEST(in.at(1).protocol == p::security_protocol_tcp);
    BOOST_TEST(in.at(1).from == 443U);
    BOOST_TEST(in.at(1).length == 16U);
    BOOST_TEST(std::to_integer<unsigned>(in.at(1).peer.at(1)) == 1U);
    BOOST_REQUIRE(one.groups.front().outbound.size() == 1U);
    BOOST_TEST(one.groups.front().outbound.front().all_protocols());
    // Both attached members, with their groups; only a's tracking.
    BOOST_REQUIRE(one.members.size() == 2U);
    BOOST_TEST(one.members.at(0).nic_id == a);
    BOOST_TEST(one.members.at(1).nic_id == b);
    BOOST_TEST(one.members.at(1).groups == std::vector<std::uint64_t>{db});
    BOOST_REQUIRE(one.tracking.size() == 1U);
    BOOST_TEST(one.tracking.front().nic_id == a);
    BOOST_TEST(one.tracking.front().tcp_established == 600U);
    BOOST_TEST(one.tracking.front().udp == 45U);
    // Server 2 gets db, its peer rule naming web, and the default
    // tracking.
    const auto two = policy_of(n, v._vpc_id, 2);
    BOOST_REQUIRE(two.groups.size() == 1U);
    BOOST_TEST(two.groups.front().group_id == db);
    BOOST_REQUIRE(two.groups.front().inbound.size() == 1U);
    BOOST_TEST(two.groups.front().inbound.front().peer_group() == web);
    BOOST_TEST(two.groups.front().inbound.front().from == 5432U);
    BOOST_TEST(two.tracking.front().tcp_established == p::default_tcp_established_timeout);
    // The map marks both enforced; c joins the default group when
    // attached, and server 1 then carries that group too.
    const auto m = map_of(n, v._vpc_id, 1);
    BOOST_REQUIRE(m.entries.size() == 2U);
    BOOST_TEST(m.entries.at(0).security_groups_enforced);
    BOOST_TEST(m.entries.at(1).security_groups_enforced);
    n.attach(c, 102, 1);
    const auto after = policy_of(n, v._vpc_id, 1);
    BOOST_TEST(after.policy_version > one.policy_version);
    BOOST_REQUIRE(after.groups.size() == 2U);
    BOOST_TEST(after.groups.at(0).group_id == v._default_group_id);
    BOOST_TEST(after.groups.at(0).outbound.size() == 2U);  // 0.0.0.0/0 and ::/0
    BOOST_TEST(after.members.size() == 3U);
}

BOOST_AUTO_TEST_CASE(a_vpc_from_before_security_groups_has_no_policy) {
    net n;
    const auto v = n.vpc({ip(10, 0, 0, 0), 16});
    auto copy = n.rec(v._vpc_id);
    copy._policy_version = 0;
    BOOST_TEST(!ec2::build_security_policy(n.sm, copy, 1, k_key).has_value());
    BOOST_TEST(!ec2::encode_security_policy_for(n.sm, copy, 1, k_key).has_value());
}

BOOST_AUTO_TEST_CASE(gateways_and_their_routes_reach_the_config) {
    net n;
    const auto v = n.vpc({ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 5, 0}));
    const auto subnet = n.subnet(v._vpc_id, {ip(10, 0, 1, 0), 24});
    const auto nic = n.interface(subnet);
    n.attach(nic, 100, 1);
    const auto igw = n.id();
    const auto eigw = n.id();
    n.must(ec2::attach_internet_gateway_command{k_account, v._vpc_id, igw});
    n.must(ec2::create_egress_gateway_command{k_account, v._vpc_id, eigw, {}});
    ec2::put_route_command four;
    four._account = k_account;
    four._table_id = v._main_table_id;
    four._gateway_kind = ec2::route_target::internet_gateway;
    four._gateway_id = igw;
    n.must(four);
    auto six = four;
    six._family = 6;
    six._gateway_kind = ec2::route_target::egress_only_internet_gateway;
    six._gateway_id = eigw;
    n.must(six);
    const auto routes_to = [](const p::VpcConfigFrame& f, std::uint64_t target) {
        for (const auto& t : f.tables) {
            for (const auto& r : t.routes) {
                if (r.target_nic == target) {
                    return r.kind;
                }
            }
        }
        BOOST_FAIL("no route");
        return p::RouteKind::local;
    };
    const auto f = config_of(n, v._vpc_id, 1);
    BOOST_REQUIRE(f.gateways.size() == 2U);
    BOOST_TEST(f.gateways.at(0).gateway_id == igw);
    BOOST_TEST((f.gateways.at(0).kind == p::GatewayKind::igw));
    BOOST_TEST((f.gateways.at(1).kind == p::GatewayKind::eigw));
    BOOST_TEST((routes_to(f, igw) == p::RouteKind::igw));
    BOOST_TEST((routes_to(f, eigw) == p::RouteKind::eigw));
    // Gone gateways leave the frame; their routes still drop what they
    // match, as interface routes to an ID no interface holds.
    n.must(ec2::detach_internet_gateway_command{k_account, v._vpc_id, igw});
    n.must(ec2::delete_egress_gateway_command{k_account, eigw});
    const auto after = config_of(n, v._vpc_id, 1);
    BOOST_TEST(after.config_version > f.config_version);
    BOOST_TEST(after.gateways.empty());
    BOOST_TEST((routes_to(after, igw) == p::RouteKind::nic));
    BOOST_TEST((routes_to(after, eigw) == p::RouteKind::nic));
    BOOST_TEST(after.gateway(igw) == nullptr);
    const auto m = map_of(n, v._vpc_id, 1);
    BOOST_TEST(std::ranges::none_of(
        m.entries, [&](const auto& e) { return e.nic_id == igw || e.nic_id == eigw; }));
}

BOOST_AUTO_TEST_CASE(nat_gateways_reach_the_config_with_their_addresses) {
    net n;
    const auto v = n.vpc({ip(10, 0, 0, 0), 16}, v6({0xfd, 0x4b, 0x59, 0, 0, 6, 0}));
    const auto subnet = n.subnet(v._vpc_id, {ip(10, 0, 1, 0), 24});
    const auto nic = n.interface(subnet);
    n.attach(nic, 100, 1);
    const auto nat = n.id();
    ec2::create_nat_gateway_command c;
    c._account = k_account;
    c._nat_id = nat;
    c._interface._account = k_account;
    c._interface._interface_id = n.id();
    c._interface._subnet_id = subnet;
    c._interface._ipv4 = {ip(10, 0, 1, 77)};
    c._interface._ipv6_subnet_default = false;
    c._interface._enforced = false;
    n.must(c);
    ec2::put_route_command route;
    route._account = k_account;
    route._table_id = v._main_table_id;
    route._gateway_kind = ec2::route_target::nat_gateway;
    route._gateway_id = nat;
    n.must(route);
    const auto f = config_of(n, v._vpc_id, 1);
    const auto* g = f.gateway(nat);
    BOOST_REQUIRE(g != nullptr);
    BOOST_TEST((g->kind == p::GatewayKind::nat));
    BOOST_TEST(g->subnet_id == subnet);
    BOOST_REQUIRE(g->addresses.size() == 1U);
    BOOST_TEST((g->addresses.front() == ec2::network_frames_detail::v4(ip(10, 0, 1, 77))));
    BOOST_TEST(g->blocks.empty());  // the edge group's grants come later
    const auto kind_to = [&](const p::VpcConfigFrame& frame) {
        for (const auto& t : frame.tables) {
            for (const auto& r : t.routes) {
                if (r.target_nic == nat) {
                    return r.kind;
                }
            }
        }
        BOOST_FAIL("no route");
        return p::RouteKind::local;
    };
    BOOST_TEST((kind_to(f) == p::RouteKind::nat));
    n.must(ec2::delete_nat_gateway_command{k_account, nat});
    const auto after = config_of(n, v._vpc_id, 1);
    BOOST_TEST(after.gateway(nat) == nullptr);
    BOOST_TEST((kind_to(after) == p::RouteKind::nic));
}
