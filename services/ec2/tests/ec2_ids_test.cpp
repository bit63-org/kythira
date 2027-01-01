// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// EC2 resource IDs through antikythera's proto::ec2_id
// (`.kiro/specs/ec2-compatible-api/` tasks 1 and 4, design "Identifiers",
// Requirement 4.1): every kind renders to its prefix, `0` and 16 lower-case
// hex digits, parses back to the same 64-bit ID, refuses another kind's
// prefix and any other shape, and IDs the catalog hands out stay distinct
// as text.

#define BOOST_TEST_MODULE ec2_ids_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_ids.hpp>

#include <array>
#include <cstdint>
#include <limits>
#include <random>
#include <set>
#include <string>

namespace ec2 = kythira::ec2;

namespace {

constexpr std::array all_kinds{
    ec2::id_kind::instance,
    ec2::id_kind::volume,
    ec2::id_kind::snapshot,
    ec2::id_kind::image,
    ec2::id_kind::vpc,
    ec2::id_kind::subnet,
    ec2::id_kind::route_table,
    ec2::id_kind::network_interface,
    ec2::id_kind::route_table_association,
    ec2::id_kind::vpc_cidr_association,
    ec2::id_kind::subnet_cidr_association,
    ec2::id_kind::network_interface_attachment,
    ec2::id_kind::security_group,
    ec2::id_kind::security_group_rule,
    ec2::id_kind::internet_gateway,
    ec2::id_kind::egress_only_internet_gateway,
    ec2::id_kind::address_allocation,
    ec2::id_kind::address_association,
    ec2::id_kind::nat_gateway,
};
static_assert(all_kinds.size() == ec2::k_id_kinds);

}  // namespace

BOOST_AUTO_TEST_CASE(renders_ec2_shape) {
    BOOST_TEST(ec2::render_id(ec2::id_kind::instance, 1) == "i-00000000000000001");
    BOOST_TEST(ec2::render_id(ec2::id_kind::volume, 0xabcdef) == "vol-00000000000abcdef");
    BOOST_TEST(ec2::render_id(ec2::id_kind::subnet, std::numeric_limits<std::uint64_t>::max()) ==
               "subnet-0ffffffffffffffff");
    BOOST_TEST(ec2::render_id(ec2::id_kind::vpc_cidr_association, 0x10) ==
               "vpc-cidr-assoc-00000000000000010");
    for (const auto k : all_kinds) {
        const auto text = ec2::render_id(k, 42);
        BOOST_TEST(text.size() == ec2::id_prefix(k).size() + 17);
        BOOST_TEST(text.starts_with(ec2::id_prefix(k)));
    }
}

BOOST_AUTO_TEST_CASE(parses_back_for_every_kind) {
    std::mt19937_64 rng{7};
    for (const auto k : all_kinds) {
        for (int i = 0; i < 200; ++i) {
            const std::uint64_t id = rng();
            const auto back = ec2::parse_id(k, ec2::render_id(k, id));
            BOOST_REQUIRE(back.has_value());
            BOOST_TEST(*back == id);
        }
    }
}

BOOST_AUTO_TEST_CASE(refuses_other_kinds_and_shapes) {
    const auto vol = ec2::render_id(ec2::id_kind::volume, 5);
    BOOST_TEST(!ec2::parse_id(ec2::id_kind::instance, vol).has_value());
    BOOST_TEST(!ec2::parse_id(ec2::id_kind::snapshot, vol).has_value());
    // `vpc-` must not accept `vpc-cidr-assoc-`, nor the other way round.
    const auto assoc = ec2::render_id(ec2::id_kind::vpc_cidr_association, 5);
    BOOST_TEST(!ec2::parse_id(ec2::id_kind::vpc, assoc).has_value());
    BOOST_TEST(
        !ec2::parse_id(ec2::id_kind::vpc_cidr_association, ec2::render_id(ec2::id_kind::vpc, 5))
             .has_value());
    for (const char* bad : {"vol-", "vol-1", "vol-1000000000000000a", "vol-0000000000000000A",
                            "vol-0000000000000000g", "vol-00000000000000000a",
                            "VOL-00000000000000005", "vol-0123456789abcdef"}) {
        BOOST_TEST(!ec2::parse_id(ec2::id_kind::volume, bad).has_value(), bad);
    }
    // AWS's own 8-digit IDs are not ones this region issued.
    BOOST_TEST(!ec2::parse_id(ec2::id_kind::instance, "i-1234abcd").has_value());
}

BOOST_AUTO_TEST_CASE(malformed_codes) {
    BOOST_TEST(ec2::malformed_id_code(ec2::id_kind::instance) == "InvalidInstanceID.Malformed");
    BOOST_TEST(ec2::malformed_id_code(ec2::id_kind::image) == "InvalidAMIID.Malformed");
    BOOST_TEST(ec2::malformed_id_code(ec2::id_kind::network_interface) ==
               "InvalidNetworkInterfaceID.Malformed");
    BOOST_TEST(ec2::malformed_id_code(ec2::id_kind::subnet_cidr_association).empty());
}

// Requirement 4.1: blocks from the catalog never overlap, so the text of
// every ID handed out is distinct too.
BOOST_AUTO_TEST_CASE(catalog_ids_render_distinct) {
    ec2::catalog_state_machine cat{ec2::catalog_config{}};
    std::set<std::string> seen;
    for (std::uint64_t round = 0; round < 20; ++round) {
        const auto r = ec2::decode_result(cat.apply(
            ec2::encode_command(ec2::allocate_ids_command{ec2::id_kind::volume, 50}), round + 1));
        BOOST_REQUIRE((r._status == ec2::catalog_status::ok));
        ec2::id_block block{r._first, r._end};
        while (const auto id = block.take()) {
            BOOST_TEST(seen.insert(ec2::render_id(ec2::id_kind::volume, *id)).second);
        }
    }
    BOOST_TEST(seen.size() == 1000U);
}
