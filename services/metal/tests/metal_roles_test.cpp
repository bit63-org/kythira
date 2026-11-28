// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 1 (Requirement 15.1): KYTHIRA_METAL_ROLES parses to a role set,
// unset runs every layer, and the start-time check refuses a split layout
// that is missing what its layers need to reach each other.

#define BOOST_TEST_MODULE metal_roles_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/metal_roles.hpp>

#include <stdexcept>

namespace m = kythira::metal;

BOOST_AUTO_TEST_CASE(unset_runs_every_layer) {
    BOOST_TEST((m::metal_roles_from_env(nullptr) == m::all_metal_roles()));
    BOOST_TEST(m::metal_role_plan{}.co_located());
    BOOST_TEST(m::metal_role_names(m::all_metal_roles()) == "gateway,front_end,data,boot");
}

BOOST_AUTO_TEST_CASE(parses_subsets_with_blanks) {
    const auto roles = m::parse_metal_roles(" data , boot ");
    BOOST_TEST(roles.has(m::data_role));
    BOOST_TEST(roles.has(m::boot_role));
    BOOST_TEST(!roles.has(m::gateway_role));
    BOOST_TEST(m::metal_role_names(roles) == "data,boot");
    // boot rides on the shared segments bit.
    BOOST_TEST(m::parse_metal_roles("boot").has(kythira::layers::role::segments));
}

BOOST_AUTO_TEST_CASE(refuses_bad_values) {
    BOOST_CHECK_THROW((void)m::parse_metal_roles(""), std::invalid_argument);
    BOOST_CHECK_THROW((void)m::parse_metal_roles("  "), std::invalid_argument);
    BOOST_CHECK_THROW((void)m::parse_metal_roles("data,,boot"), std::invalid_argument);
    BOOST_CHECK_THROW((void)m::parse_metal_roles("data,data"), std::invalid_argument);
    BOOST_CHECK_THROW((void)m::parse_metal_roles("segments"), std::invalid_argument);
    BOOST_CHECK_THROW((void)m::parse_metal_roles("Boot"), std::invalid_argument);
    BOOST_CHECK_THROW((void)m::parse_metal_roles("data,"), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(plan_answers_per_layer) {
    const m::metal_role_plan boot_only{m::role_set{m::boot_role}};
    BOOST_TEST(boot_only.runs_boot());
    BOOST_TEST(boot_only.boot_dials_data());
    BOOST_TEST(!boot_only.runs_data());
    const m::metal_role_plan gateway_only{m::role_set{m::gateway_role}};
    BOOST_TEST(gateway_only.relays_to_front_ends());
    const m::metal_role_plan front{m::role_set{m::gateway_role, m::front_end_role}};
    BOOST_TEST(!front.relays_to_front_ends());
    BOOST_TEST(front.uses_remote_data());
    const m::metal_role_plan data{m::role_set{m::data_role, m::boot_role}};
    BOOST_TEST(!data.boot_dials_data());
}

BOOST_AUTO_TEST_CASE(start_check) {
    m::metal_role_inputs in;
    BOOST_TEST(!m::check_metal_roles(in).has_value());

    in.roles = m::role_set{};
    BOOST_TEST(m::check_metal_roles(in).has_value());

    // The usual split: data off the LAN, a boot node on it.
    in.roles = m::role_set{m::boot_role};
    auto why = m::check_metal_roles(in);
    BOOST_REQUIRE(why.has_value());
    BOOST_TEST(why->find("KYTHIRA_METAL_DATA_URLS") != std::string::npos);
    in.has_data_urls = true;
    why = m::check_metal_roles(in);
    BOOST_REQUIRE(why.has_value());
    BOOST_TEST(why->find("mutual TLS") != std::string::npos);
    in.has_peer_tls = true;
    BOOST_TEST(!m::check_metal_roles(in).has_value());

    in = {};
    in.roles = m::role_set{m::gateway_role};
    in.has_peer_tls = true;
    why = m::check_metal_roles(in);
    BOOST_REQUIRE(why.has_value());
    BOOST_TEST(why->find("KYTHIRA_METAL_FRONT_END_URLS") != std::string::npos);
    in.has_front_end_backends = true;
    BOOST_TEST(!m::check_metal_roles(in).has_value());
}
