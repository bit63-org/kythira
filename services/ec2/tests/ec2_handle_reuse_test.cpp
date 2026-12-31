// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Reusable VNIs and per-VPC MACs (`.kiro/specs/ec2-controller-scale/`
// task 6, Requirements 4.3, 4.4 and 4.6): the catalog's VNI quarantine
// (freed only after every holder reports it gone and 24 hours pass, each
// reuse a new incarnation, lost servers leaving every quarantine), with a
// property test that no VNI is handed out while a server holds it; MACs
// unique within a VPC, never the gateway MAC, freed with the interface;
// both through snapshots; and DeleteVpc / CreateVpc through the front end.

#define BOOST_TEST_MODULE ec2_handle_reuse_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>

#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;

namespace {

constexpr std::int64_t k_day = 24LL * 60 * 60 * 1000;

struct catalog {
    ec2::catalog_state_machine sm;
    std::uint64_t index = 0;
    auto run(const ec2::catalog_command& c) -> ec2::catalog_result {
        return ec2::decode_result(sm.apply(ec2::encode_command(c), ++index));
    }
    auto round_trip() -> void {
        ec2::catalog_state_machine fresh;
        fresh.restore_from_snapshot(sm.get_state(), index);
        BOOST_REQUIRE(fresh.get_state() == sm.get_state());
        BOOST_REQUIRE(fresh.quarantined_vnis() == sm.quarantined_vnis());
        BOOST_REQUIRE(fresh.free_vnis() == sm.free_vnis());
        sm = std::move(fresh);
    }
};

struct network {
    ec2::network_state_machine sm;
    std::uint64_t index = 0;
    std::uint64_t next_id = 1;
    auto run(const ec2::network_command& c) -> ec2::network_result {
        return ec2::decode_network_result(sm.apply(ec2::encode_command(c), ++index));
    }
    auto id() -> std::uint64_t { return next_id++; }
    auto vpc(std::uint32_t vni, std::uint32_t incarnation = 1)
        -> std::pair<std::uint64_t, std::uint64_t> {
        ec2::create_vpc_command v;
        v._account = "111122223333";
        v._vpc_id = id();
        v._vni = vni;
        v._incarnation = incarnation;
        v._block_association_id = id();
        v._cidr = {0x0a000000, 16};
        v._main_table_id = id();
        v._main_association_id = id();
        BOOST_REQUIRE(run(v).ok());
        const auto subnet = id();
        BOOST_REQUIRE(run(ec2::create_subnet_command{
                              "111122223333", subnet, v._vpc_id, "z", {0x0a000000, 16}})
                          .ok());
        return {v._vpc_id, subnet};
    }
    auto nic(std::uint64_t subnet, std::uint64_t mac = 0) -> ec2::network_result {
        ec2::create_interface_command n;
        n._account = "111122223333";
        n._interface_id = id();
        n._subnet_id = subnet;
        n._mac = mac;
        auto r = run(n);
        r._interface_id = n._interface_id;
        return r;
    }
};

}  // namespace

// ---- VNIs --------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(vni_waits_for_every_holder_and_the_quarantine) {
    catalog c;
    const auto a = c.run(ec2::allocate_vni_command{});
    BOOST_TEST(a._incarnation == 1U);
    const auto b = c.run(ec2::allocate_vni_command{});
    BOOST_TEST(b._first == a._first + 1);
    const auto vni = static_cast<std::uint32_t>(a._first);

    BOOST_TEST((c.run(ec2::free_vni_command{
                          ._vni = vni, ._incarnation = 1, ._now_ms = 1000, ._servers = {7, 8}})
                    ._status == ec2::catalog_status::ok));
    // A retried free keeps the first clock and set.
    (void)c.run(ec2::free_vni_command{._vni = vni, ._incarnation = 1, ._now_ms = 5 * k_day});
    BOOST_TEST(c.sm.quarantined_vnis().at(vni)._freed_ms == 1000);
    BOOST_TEST(c.sm.quarantined_vnis().at(vni)._servers.size() == 2U);

    // Server 7 still lists it; server 8 does not.
    BOOST_TEST(c.run(ec2::vnis_held_command{._server = 7, ._held = {vni}})._expired == 0U);
    BOOST_TEST(c.run(ec2::vnis_held_command{._server = 8, ._held = {}})._expired == 1U);
    BOOST_TEST(c.run(ec2::sweep_vnis_command{2 * k_day})._expired == 0U);
    // A new VNI comes from the counter meanwhile.
    BOOST_TEST(c.run(ec2::allocate_vni_command{})._first == b._first + 1);
    c.round_trip();

    // Server 7 lets go; the quarantine still has to pass from the free.
    (void)c.run(ec2::vnis_held_command{._server = 7, ._held = {}});
    BOOST_TEST(c.run(ec2::sweep_vnis_command{k_day})._expired == 0U);
    BOOST_TEST(c.run(ec2::sweep_vnis_command{k_day + 1000})._expired == 1U);
    BOOST_TEST(c.sm.free_vnis().at(vni) == 1U);
    c.round_trip();
    const auto again = c.run(ec2::allocate_vni_command{});
    BOOST_TEST(again._first == vni);
    BOOST_TEST(again._incarnation == 2U);
    BOOST_TEST(c.sm.free_vnis().empty());
}

BOOST_AUTO_TEST_CASE(lost_servers_leave_every_quarantine) {
    catalog c;
    std::vector<std::uint32_t> vnis;
    for (int i = 0; i < 3; ++i) {
        vnis.push_back(static_cast<std::uint32_t>(c.run(ec2::allocate_vni_command{})._first));
        (void)c.run(ec2::free_vni_command{
            ._vni = vnis.back(), ._incarnation = 1, ._now_ms = 0, ._servers = {9}});
    }
    // An inventory that still lists them changes nothing; losing it does.
    BOOST_TEST(c.run(ec2::vnis_held_command{._server = 9, ._held = vnis})._expired == 0U);
    BOOST_TEST(c.run(ec2::vnis_held_command{._server = 9, ._held = vnis, ._lost = true})._expired ==
               3U);
    BOOST_TEST(c.run(ec2::sweep_vnis_command{k_day})._expired == 3U);
}

BOOST_AUTO_TEST_CASE(free_refuses_what_was_never_handed_out) {
    catalog c;
    const auto vni = static_cast<std::uint32_t>(c.run(ec2::allocate_vni_command{})._first);
    BOOST_TEST(
        (c.run(ec2::free_vni_command{._vni = vni + 1})._status == ec2::catalog_status::invalid));
    BOOST_TEST((c.run(ec2::free_vni_command{._vni = 5})._status == ec2::catalog_status::invalid));
    BOOST_TEST((c.run(ec2::free_vni_command{._vni = vni, ._incarnation = 0})._status ==
                ec2::catalog_status::invalid));
    (void)c.run(ec2::free_vni_command{._vni = vni, ._incarnation = 1});
    (void)c.run(ec2::sweep_vnis_command{k_day});
    // Free already: a second free is refused, not a second quarantine.
    BOOST_TEST((c.run(ec2::free_vni_command{._vni = vni, ._incarnation = 1})._status ==
                ec2::catalog_status::invalid));
    BOOST_TEST(
        (c.run(ec2::vnis_held_command{._server = 0})._status == ec2::catalog_status::invalid));
}

// Property: under random deletes, inventories, losses, sweeps and
// snapshots, a VNI is never handed out while a server that held it has
// not reported it gone (or been lost), nor before 24 hours, and every
// reuse raises its incarnation.
BOOST_AUTO_TEST_CASE(property_no_vni_reused_while_held) {
    for (std::uint64_t seed = 1; seed <= 20; ++seed) {
        std::mt19937_64 rng{seed};
        catalog c;
        std::int64_t now = 0;
        std::map<std::uint32_t, std::uint32_t> live;            // vni -> incarnation in use
        std::map<std::uint32_t, std::set<std::uint64_t>> held;  // vni -> servers holding it
        std::map<std::uint32_t, std::int64_t> freed_at;
        std::map<std::uint32_t, std::uint32_t> last_incarnation;
        std::set<std::uint64_t> lost;
        for (int step = 0; step < 400; ++step) {
            now += static_cast<std::int64_t>(rng() % (6 * 60 * 60 * 1000));
            switch (rng() % 6) {
                case 0: {
                    const auto r = c.run(ec2::allocate_vni_command{});
                    const auto vni = static_cast<std::uint32_t>(r._first);
                    BOOST_REQUIRE(!live.contains(vni));
                    BOOST_REQUIRE(held[vni].empty());
                    if (freed_at.contains(vni)) {
                        BOOST_REQUIRE(now - freed_at[vni] >= k_day);
                        BOOST_REQUIRE(r._incarnation == last_incarnation[vni] + 1);
                    } else {
                        BOOST_REQUIRE(r._incarnation == 1U);
                    }
                    live[vni] = r._incarnation;
                    last_incarnation[vni] = r._incarnation;
                    freed_at.erase(vni);
                    for (std::uint64_t s = 1; s <= 6; ++s) {
                        if (!lost.contains(s) && rng() % 2 == 0) {
                            held[vni].insert(s);
                        }
                    }
                    break;
                }
                case 1: {
                    if (live.empty()) {
                        break;
                    }
                    auto it = live.begin();
                    std::advance(it, static_cast<std::ptrdiff_t>(rng() % live.size()));
                    const auto [vni, inc] = *it;
                    (void)c.run(
                        ec2::free_vni_command{._vni = vni,
                                              ._incarnation = inc,
                                              ._now_ms = now,
                                              ._servers = {held[vni].begin(), held[vni].end()}});
                    freed_at[vni] = now;
                    live.erase(it);
                    break;
                }
                case 2: {
                    // A server's inventory: it drops some freed VNIs.
                    const std::uint64_t s = 1 + rng() % 6;
                    if (lost.contains(s)) {
                        break;
                    }
                    std::vector<std::uint32_t> list;
                    for (auto& [vni, servers] : held) {
                        if (!servers.contains(s)) {
                            continue;
                        }
                        if (!live.contains(vni) && rng() % 2 == 0) {
                            servers.erase(s);
                        } else {
                            list.push_back(vni);
                        }
                    }
                    (void)c.run(ec2::vnis_held_command{._server = s, ._held = list});
                    break;
                }
                case 3: {
                    const std::uint64_t s = 1 + rng() % 6;
                    if (rng() % 8 == 0) {
                        lost.insert(s);
                        for (auto& [vni, servers] : held) {
                            servers.erase(s);
                        }
                        (void)c.run(ec2::vnis_held_command{._server = s, ._lost = true});
                    }
                    break;
                }
                case 4:
                    (void)c.run(ec2::sweep_vnis_command{now});
                    break;
                default:
                    c.round_trip();
                    break;
            }
        }
    }
}

// ---- MACs --------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(macs_are_per_vpc_and_freed_with_the_interface) {
    network n;
    const auto [vpc_a, subnet_a] = n.vpc(4096);
    const auto [vpc_b, subnet_b] = n.vpc(4097, 3);
    BOOST_TEST(n.sm.find_vpc(vpc_b)->_incarnation == 3U);
    const auto a1 = n.nic(subnet_a);
    const auto a2 = n.nic(subnet_a);
    const auto b1 = n.nic(subnet_b);
    BOOST_REQUIRE(a1.ok());
    BOOST_REQUIRE(a2.ok());
    BOOST_REQUIRE(b1.ok());
    BOOST_TEST(a1._mac == 0x02'4b'59'00'00'01ULL);
    BOOST_TEST(a2._mac == 0x02'4b'59'00'00'02ULL);
    // The same MAC in two VPCs: unique per VPC only.
    BOOST_TEST(b1._mac == a1._mac);
    BOOST_TEST(n.sm.find_interface(a1._interface_id)->_mac == a1._mac);

    // A chosen MAC must be free in the VPC, unicast and not the gateway's.
    BOOST_TEST(n.nic(subnet_a, a1._mac)._code == "InvalidParameterValue");
    BOOST_TEST(n.nic(subnet_a, 0x02'4b'59'ff'ff'feULL)._code == "InvalidParameterValue");
    BOOST_TEST(n.nic(subnet_a, 0x03'00'00'00'00'01ULL)._code == "InvalidParameterValue");
    // Nor a BlueField-2 card's mailbox function's.
    BOOST_TEST(n.nic(subnet_a, ec2::k_card_mailbox_mac)._code == "InvalidParameterValue");
    const auto chosen = n.nic(subnet_a, 0x02'4b'59'00'00'03ULL);
    BOOST_REQUIRE(chosen.ok());
    // The counter skips a MAC an interface holds.
    BOOST_TEST(n.nic(subnet_a)._mac == 0x02'4b'59'00'00'04ULL);

    // Deleting frees the MAC to the VPC's free list, behind the counter.
    BOOST_REQUIRE(n.run(ec2::delete_interface_command{"111122223333", a2._interface_id}).ok());
    const auto* v = n.sm.find_vpc(vpc_a);
    BOOST_TEST(v->_free_macs.size() == 1U);
    BOOST_TEST(v->_free_macs.front() == a2._mac);
    BOOST_TEST(!v->_macs.contains(a2._mac));
    BOOST_TEST(n.nic(subnet_a)._mac == 0x02'4b'59'00'00'05ULL);
    // A retried create answers the same MAC.
    ec2::create_interface_command again;
    again._account = "111122223333";
    again._interface_id = chosen._interface_id;
    again._subnet_id = subnet_a;
    BOOST_TEST(n.run(again)._mac == 0x02'4b'59'00'00'03ULL);

    // Snapshots keep the counter, the free list and the incarnation, and
    // rebuild the in-use set.
    ec2::network_state_machine fresh;
    fresh.restore_from_snapshot(n.sm.get_state(), n.index);
    BOOST_TEST(fresh.get_state() == n.sm.get_state());
    BOOST_TEST((*fresh.find_vpc(vpc_a) == *n.sm.find_vpc(vpc_a)));
    BOOST_TEST(fresh.find_vpc(vpc_b)->_incarnation == 3U);
}

// DeleteVpc tells the catalog which servers held the VNI.
BOOST_AUTO_TEST_CASE(delete_vpc_names_the_servers_that_applied_its_maps) {
    network n;
    const auto [vpc, subnet] = n.vpc(4100, 2);
    const auto nic = n.nic(subnet);
    ec2::attach_interface_command a;
    a._account = "111122223333";
    a._interface_id = nic._interface_id;
    a._attachment._attachment_id = n.id();
    a._attachment._instance_id = 77;
    a._attachment._server_id = 31;
    a._attachment._vtep[0] = 0xfd;
    a._attachment._vtep[15] = 31;
    const auto attached = n.run(a);
    BOOST_REQUIRE(attached.ok());
    BOOST_REQUIRE(n.run(ec2::map_applied_command{vpc, 31, attached._map_version}).ok());
    BOOST_REQUIRE(
        n.run(ec2::detach_interface_command{"111122223333", a._attachment._attachment_id}).ok());
    BOOST_REQUIRE(n.run(ec2::delete_interface_command{"111122223333", nic._interface_id}).ok());
    BOOST_REQUIRE(n.run(ec2::delete_subnet_command{"111122223333", subnet}).ok());
    const auto r = n.run(ec2::delete_vpc_command{"111122223333", vpc});
    BOOST_REQUIRE(r.ok());
    BOOST_TEST(r._vni == 4100U);
    BOOST_TEST(r._incarnation == 2U);
    BOOST_TEST((r._servers == std::vector<std::uint64_t>{31}));
}

// ---- through the front end ---------------------------------------------------

namespace {

namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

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

auto element(const std::string& xml, std::string_view tag) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto a = xml.find(open);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find("</" + std::string(tag) + ">", a);
    return xml.substr(a + open.size(), b - a - open.size());
}

}  // namespace

BOOST_AUTO_TEST_CASE(delete_and_create_vpc_reuse_the_vni) {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::local_network_store store;
    static const std::array<unsigned char, 32> key{1, 2, 3};
    ec2::vpc_service svc{
        store,
        ec2::region_config{
            "us-east-1", "ec2.us-east-1.amazonaws.com", {{"us-east-1a", "use1-az1"}}},
        std::make_shared<const kythira::aws_query::marker_sealer>(key)};
    svc.register_with(fe);
    const auto call = [&](std::string body) {
        ec2::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = std::move(body) + "&Version=2016-11-15";
        r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
        auto out = fe.handle(r);
        BOOST_TEST_INFO(out._body);
        BOOST_TEST(out._status == 200U);
        return out._body;
    };
    const auto first =
        call("Action=CreateVpc&CidrBlock=10.1.0.0/16&AmazonProvidedIpv6CidrBlock=true");
    const auto vpc = element(first, "vpcId");
    // The VPC's /56 is derived from its VNI, so it shows which VNI it got.
    const auto block = element(call("Action=DescribeVpcs&VpcId.1=" + vpc), "ipv6CidrBlock");
    BOOST_REQUIRE(!block.empty());
    call("Action=DeleteVpc&VpcId=" + vpc);
    // Nothing applied its maps, so only the day has to pass.
    const auto later = ec2::vpc_detail::now_ms() + k_day + 1;
    BOOST_TEST(store.catalog(ec2::sweep_vnis_command{later})->_expired == 1U);
    const auto second =
        call("Action=CreateVpc&CidrBlock=10.2.0.0/16&AmazonProvidedIpv6CidrBlock=true");
    const auto vpc2 = element(second, "vpcId");
    BOOST_TEST(vpc2 != vpc);  // VPC IDs are never reused
    BOOST_TEST(element(call("Action=DescribeVpcs&VpcId.1=" + vpc2), "ipv6CidrBlock") == block);
    std::uint32_t incarnation = 0;
    store.read([&](const ec2::network_state_machine& sm) {
        for (const auto& [id, v] : sm.vpcs()) {
            if (v._ipv6) {
                incarnation = v._incarnation;
            }
        }
    });
    BOOST_TEST(incarnation == 2U);
}
