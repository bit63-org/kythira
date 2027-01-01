// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The controller's inventory and placement (task 11; design "Striping",
// "Thin provisioning and reservations"; Requirements 3.2, 4.3, 4.4, 5.1,
// 5.3, 5.4 and 12.2).

#define BOOST_TEST_MODULE khold_controller_placement_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/placement.hpp>

#include <algorithm>
#include <cstdint>
#include <set>
#include <vector>

namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
using kc::PlacementError;

namespace {

constexpr std::uint64_t gib = std::uint64_t{1} << 30U;
constexpr std::uint32_t one_gbe = 1000;
constexpr std::uint32_t twenty_five_gbe = 25000;

auto server(std::uint64_t id, std::uint32_t link, std::size_t drives = 1,
            std::uint64_t drive_bytes = 4096 * gib, std::uint32_t rack = 0) -> kc::StorageServer {
    kc::StorageServer s;
    s.server_id = id;
    s.port = 7000;
    s.link_mbps = link;
    s.rack = rack;
    for (std::size_t d = 0; d < drives; ++d) {
        s.drives.push_back({.index = static_cast<std::uint8_t>(d),
                            .capacity_bytes = drive_bytes,
                            .used_bytes = 0,
                            .read_iops = 400'000,
                            .write_iops = 200'000});
    }
    return s;
}

auto fleet(std::size_t n, std::uint32_t link) -> kc::Inventory {
    kc::Inventory inv;
    for (std::uint64_t id = 1; id <= n; ++id) {
        inv.set_server(server(id, link));
    }
    return inv;
}

auto general(std::uint32_t mibs) -> kc::VolumeRequest {
    return {.capacity_bytes = 100 * gib, .iops = 3000, .mib_per_s = mibs};
}

auto provisioned(std::uint32_t mibs) -> kc::VolumeRequest {
    return {.capacity_bytes = 100 * gib,
            .iops = 3000,
            .mib_per_s = mibs,
            .data_replicas = 3,
            .witnesses = 0};
}

}  // namespace

// The design's worked numbers (design "Choosing G").
BOOST_AUTO_TEST_CASE(width_follows_the_link_and_the_class, *boost::unit_test::timeout(30)) {
    // 1 GbE, general at 1,000 MiB/s: about 117 MiB/s a leader, G 13.
    auto hobby = fleet(16, one_gbe);
    auto p = hobby.place(general(1000));
    BOOST_REQUIRE(p.has_value());
    BOOST_CHECK_EQUAL(p->width, 13U);
    // 25 GbE, general: G_min.
    auto fast = fleet(4, twenty_five_gbe);
    p = fast.place(general(1000));
    BOOST_REQUIRE(p.has_value());
    BOOST_CHECK_EQUAL(p->width, 2U);
    // 25 GbE, provisioned at 2,000 MiB/s: the leader sends twice, G 3.
    auto six = fleet(6, twenty_five_gbe);
    p = six.place(provisioned(2000));
    BOOST_REQUIRE(p.has_value());
    BOOST_CHECK_EQUAL(p->width, 3U);
    // 1 GbE, provisioned at 2,000 MiB/s: refused, not accepted and slow.
    auto eight = fleet(8, one_gbe);
    const auto refused = eight.place(provisioned(2000));
    BOOST_REQUIRE(!refused.has_value());
    BOOST_CHECK(refused.error() == PlacementError::insufficient_budget);
}

BOOST_AUTO_TEST_CASE(members_land_on_distinct_servers_and_domains, *boost::unit_test::timeout(30)) {
    auto inv = fleet(6, twenty_five_gbe);
    const auto p = inv.place(general(250));
    BOOST_REQUIRE(p.has_value());
    std::set<std::uint64_t> leaders;
    for (const auto& g : p->groups) {
        BOOST_REQUIRE_EQUAL(g.members.size(), 3U);
        BOOST_CHECK(g.members[0].kind == proto::MemberKind::data);
        BOOST_CHECK(g.members[1].kind == proto::MemberKind::data);
        BOOST_CHECK(g.members[2].kind == proto::MemberKind::witness);
        std::set<std::uint64_t> servers;
        for (const auto& m : g.members) {
            servers.insert(m.server_id);
        }
        BOOST_CHECK_EQUAL(servers.size(), 3U);
        leaders.insert(g.members[0].server_id);
    }
    // No server leads two of the volume's groups while others lead none.
    BOOST_CHECK_EQUAL(leaders.size(), p->groups.size());

    // Racks reported: two servers share rack 1, so a general group needs
    // the third rack; with only two racks there is no placement.
    kc::Inventory racks;
    racks.set_server(server(1, twenty_five_gbe, 1, 4096 * gib, 1));
    racks.set_server(server(2, twenty_five_gbe, 1, 4096 * gib, 1));
    racks.set_server(server(3, twenty_five_gbe, 1, 4096 * gib, 2));
    const auto none = racks.place(general(250));
    BOOST_REQUIRE(!none.has_value());
    BOOST_CHECK(none.error() == PlacementError::too_few_servers);
    racks.set_server(server(4, twenty_five_gbe, 1, 4096 * gib, 3));
    const auto ok = racks.place(general(250));
    BOOST_REQUIRE(ok.has_value());
    for (const auto& g : ok->groups) {
        std::set<std::uint32_t> used;
        for (const auto& m : g.members) {
            used.insert(racks.server(m.server_id)->rack);
        }
        BOOST_CHECK_EQUAL(used.size(), 3U);  // the witness's rack too
    }
}

BOOST_AUTO_TEST_CASE(reservations_spread_over_drives_and_refuse_when_full,
                     *boost::unit_test::timeout(30)) {
    // Three servers, two 100 GiB drives each; a 200 GiB general volume
    // is two columns of 100 GiB: four data replicas, one per drive at most.
    kc::Inventory inv;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        inv.set_server(server(id, twenty_five_gbe, 2, 100 * gib));
    }
    kc::VolumeRequest big{.capacity_bytes = 200 * gib, .iops = 1000, .mib_per_s = 100};
    const auto p = inv.place(big);
    BOOST_REQUIRE(p.has_value());
    BOOST_CHECK_EQUAL(p->column_bytes, 100 * gib);
    std::set<std::pair<std::uint64_t, std::uint8_t>> drives;
    for (const auto& g : p->groups) {
        for (const auto& m : g.members) {
            if (m.kind == proto::MemberKind::data) {
                BOOST_CHECK(drives.insert({m.server_id, m.drive}).second);
            }
        }
    }
    inv.reserve(*p);
    BOOST_CHECK_EQUAL(
        inv.reserved_bytes(p->groups[0].members[0].server_id, p->groups[0].members[0].drive),
        100 * gib);
    // Four of six drives are full of reservations: another such volume
    // does not fit at overcommit 1.0.
    const auto second = inv.place(big);
    BOOST_REQUIRE(!second.has_value());
    // Released, it fits again; overcommit 2.0 would have let it in.
    inv.release(*p);
    BOOST_CHECK(inv.place(big).has_value());
    kc::Inventory over{kc::PoolPolicy{.overcommit_ratio = 2.0}};
    for (std::uint64_t id = 1; id <= 3; ++id) {
        over.set_server(server(id, twenty_five_gbe, 2, 100 * gib));
    }
    over.reserve(*over.place(big));
    BOOST_CHECK(over.place(big).has_value());
}

BOOST_AUTO_TEST_CASE(watermarks_stop_new_placements, *boost::unit_test::timeout(30)) {
    const kc::PoolPolicy pool;
    kc::StorageDrive d{.index = 0, .capacity_bytes = 100 * gib, .used_bytes = 10 * gib};
    BOOST_CHECK(kc::drive_state(d, pool) == proto::DriveState::ok);
    d.used_bytes = 85 * gib;
    BOOST_CHECK(kc::drive_state(d, pool) == proto::DriveState::warning);
    d.used_bytes = 95 * gib;
    BOOST_CHECK(kc::drive_state(d, pool) == proto::DriveState::full);
    d.failed = true;
    BOOST_CHECK(kc::drive_state(d, pool) == proto::DriveState::failed);

    // A server whose only drive is above the refusal watermark leads and
    // holds nothing new.
    auto inv = fleet(3, twenty_five_gbe);
    auto full = server(4, twenty_five_gbe);
    full.drives[0].used_bytes = full.drives[0].capacity_bytes;
    inv.set_server(full);
    const auto p = inv.place(general(250));
    BOOST_REQUIRE(p.has_value());
    for (const auto& g : p->groups) {
        for (const auto& m : g.members) {
            if (m.kind == proto::MemberKind::data) {
                BOOST_CHECK_NE(m.server_id, 4U);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(leader_budgets_are_shared_between_volumes, *boost::unit_test::timeout(30)) {
    // Four 1 GbE servers carry about 4 x 117 MiB/s of general leaders.
    auto inv = fleet(4, one_gbe);
    const auto first = inv.place(general(200));
    BOOST_REQUIRE(first.has_value());
    inv.reserve(*first);
    const auto second = inv.place(general(200));
    BOOST_REQUIRE(second.has_value());
    inv.reserve(*second);
    const auto third = inv.place(general(200));
    BOOST_REQUIRE(!third.has_value());
    BOOST_CHECK(third.error() == PlacementError::insufficient_budget);
}

BOOST_AUTO_TEST_CASE(placement_is_deterministic_and_validated, *boost::unit_test::timeout(30)) {
    const auto a = fleet(8, twenty_five_gbe).place(general(500));
    const auto b = fleet(8, twenty_five_gbe).place(general(500));
    BOOST_REQUIRE(a.has_value() && b.has_value());
    BOOST_CHECK(*a == *b);
    auto inv = fleet(8, twenty_five_gbe);
    BOOST_CHECK(inv.place({.capacity_bytes = 0}).error() == PlacementError::bad_request);
    BOOST_CHECK(inv.place({.capacity_bytes = gib, .data_replicas = 4, .witnesses = 2}).error() ==
                PlacementError::bad_request);
    // Layout members are listed by server ID with their endpoints.
    const auto members = kc::to_layout_members(a->groups[0], inv);
    BOOST_CHECK(std::ranges::is_sorted(members, {}, &proto::LayoutMember::server_id));
    BOOST_CHECK_EQUAL(members[0].port, 7000U);
}

// Task 32, Requirement 22.2, 22.3 and 22.9: a khold node is placed by the
// metal host it runs on, a host carries one node, and spines spread.
BOOST_AUTO_TEST_CASE(one_node_per_host_and_spines_spread, *boost::unit_test::timeout(30)) {
    kc::Inventory inv;
    auto on = [](kc::StorageServer s, std::uint64_t host, std::uint32_t spine,
                 kc::NodePlacement where) {
        s.host_id = host;
        s.spine = spine;
        s.placement = where;
        return s;
    };
    BOOST_REQUIRE(
        inv.set_server(on(server(1, twenty_five_gbe), 101, 1, kc::NodePlacement::linux_host)));
    BOOST_REQUIRE(
        inv.set_server(on(server(2, twenty_five_gbe), 102, 1, kc::NodePlacement::service_vm)));
    // A second node on host 101 (say a service VM beside the bare-metal
    // node) is refused and changes nothing.
    const auto twice =
        inv.set_server(on(server(9, twenty_five_gbe), 101, 2, kc::NodePlacement::service_vm));
    BOOST_REQUIRE(!twice.has_value());
    BOOST_CHECK(twice.error() == kc::InventoryError::host_taken);
    BOOST_CHECK(inv.server(9) == nullptr);
    BOOST_CHECK_EQUAL(*inv.on_host(101), 1U);
    BOOST_CHECK(!inv.on_host(0).has_value());
    // Refreshing a server on its own host is fine, and so is moving a
    // node to an empty host (the bare metal <-> service VM path after
    // evacuation).
    BOOST_CHECK(
        inv.set_server(on(server(1, twenty_five_gbe), 101, 1, kc::NodePlacement::linux_host)));
    auto vm = on(server(2, twenty_five_gbe), 102, 1, kc::NodePlacement::service_vm);
    vm.sharing = kc::HostSharing::mixed;
    BOOST_CHECK(inv.set_server(vm));
    BOOST_CHECK(inv.server(2)->sharing == kc::HostSharing::mixed);

    // A helm that restarts or fails over to its standby may register its
    // node again before it has the host's record back: a blank host or
    // spine keeps the known one, so the host is never freed for a second
    // node and placement keeps its members apart.
    BOOST_CHECK(
        inv.set_server(on(server(2, twenty_five_gbe), 0, 0, kc::NodePlacement::service_vm)));
    BOOST_CHECK_EQUAL(inv.server(2)->host_id, 102U);
    BOOST_CHECK_EQUAL(inv.server(2)->spine, 1U);
    BOOST_CHECK_EQUAL(*inv.on_host(102), 2U);
    BOOST_CHECK(
        !inv.set_server(on(server(9, twenty_five_gbe), 102, 1, kc::NodePlacement::linux_host)));

    // Three hosts on spine 1 and one, the highest id, on spine 2: by load
    // and id alone every group would stay on spine 1; the spine rule puts
    // a member of each group on spine 2.
    BOOST_REQUIRE(
        inv.set_server(on(server(3, twenty_five_gbe), 103, 1, kc::NodePlacement::storage_board)));
    BOOST_REQUIRE(
        inv.set_server(on(server(4, twenty_five_gbe), 104, 2, kc::NodePlacement::linux_host)));
    const auto p = inv.place(general(100));
    BOOST_REQUIRE(p.has_value());
    for (const auto& g : p->groups) {
        std::set<std::uint64_t> hosts;
        std::set<std::uint32_t> spines;
        for (const auto& m : g.members) {
            hosts.insert(inv.server(m.server_id)->host_id);
            spines.insert(inv.server(m.server_id)->spine);
        }
        BOOST_CHECK_EQUAL(hosts.size(), g.members.size());
        BOOST_CHECK_EQUAL(spines.size(), 2U);  // both spines, never one
    }

    // Two servers reporting one host could only exist if the inventory
    // were bypassed; the conflict rule still keeps them apart. Servers
    // without a host id are their own hosts.
    kc::Inventory bare;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        BOOST_REQUIRE(bare.set_server(server(id, twenty_five_gbe)));
    }
    BOOST_CHECK(bare.place(general(100)).has_value());
}
