// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file kinesis_layer_rules_test.cpp
/// @brief Which layer may call each of Kinesis's internal routes, and the
///        start-up check of a node's own layer identity
///        (.kiro/specs/kinesis-independent-layers/ task 3, Requirements
///        7.1-7.3).

#define BOOST_TEST_MODULE kinesis_layer_rules_test
#include <boost/test/unit_test.hpp>

#include <kythira/kinesis/kinesis_gateway.hpp>
#include <kythira/kinesis/kinesis_layer_rules.hpp>

#include <raft/certificate_authority.hpp>
#include <raft/certificate_provider.hpp>
#include <raft/layer_identity.hpp>

#include <string>
#include <vector>

namespace kin = kythira::kinesis;
namespace layers = kythira::layers;
namespace https = kythira::https;
using layers::role;
using layers::role_set;

namespace {

auto guard() -> layers::route_guard {
    return layers::route_guard(layers::route_guard_options{
        .service = std::string(kin::k_layer_service),
        .cluster = "c1",
        .rules = kin::layer_route_rules(kin::k_segment_path, kin::k_volume_path),
        .forward_secret = {},
        .revoked = {},
    });
}

/// Whether a caller holding `roles` (empty: no certificate) may call
/// `target`.
auto may_call(const layers::route_guard& g, std::string_view roles, std::string target) -> bool {
    https::request req;
    req.method(boost::beast::http::verb::post);
    req.target(target);
    https::request_context ctx;
    ctx.tls = true;
    if (!roles.empty()) {
        ctx.client_verified = true;
        ctx.client_uri_sans = {"kythira://kinesis/c1/7?roles=" + std::string(roles)};
    }
    return g.check(req, ctx).permitted();
}

auto cert_for(raft::testing::certificate_authority& ca, const layers::identity& who)
    -> std::string {
    raft::testing::leaf_certificate_options leaf;
    leaf.subject.common_name = "node-" + who.node_id;
    auto csr = raft::testing::generate_key_and_csr(leaf);
    raft::testing::csr_signing_options o;
    o.dns_names = {"localhost"};
    layers::add_layer_identity(o, who);
    return ca.sign_csr(csr.csr_pem, o).chain_pem;
}

}  // namespace

// Requirement 7.2: authenticated calls need gateway; the data-layer API
// front_end or data; volume calls data; segment fetches data or front_end.
BOOST_AUTO_TEST_CASE(each_internal_route_takes_only_the_layers_that_call_it) {
    const auto g = guard();
    const auto fe_call = std::string(kin::front_end_api::k_call_path);
    BOOST_TEST(may_call(g, "gateway", fe_call));
    BOOST_TEST(!may_call(g, "front_end,data,segments", fe_call));

    const auto data = std::string(kin::data_api::k_prefix) + "query";
    BOOST_TEST(may_call(g, "front_end", data));
    BOOST_TEST(may_call(g, "data", data));
    BOOST_TEST(!may_call(g, "gateway", data));
    BOOST_TEST(!may_call(g, "segments", data));

    for (const auto& between_data_nodes :
         {std::string(kin::forward::k_path), std::string(kin::forward::k_txn_path),
          std::string(kin::k_admin_path_prefix) + "volume",
          std::string(kin::k_volume_path) + "?op=read"}) {
        BOOST_TEST(may_call(g, "data", between_data_nodes), between_data_nodes);
        BOOST_TEST(!may_call(g, "gateway,front_end", between_data_nodes), between_data_nodes);
        BOOST_TEST(!may_call(g, "segments", between_data_nodes), between_data_nodes);
    }

    const auto fetch = std::string(kin::k_segment_path) + "?stream=s";
    BOOST_TEST(may_call(g, "data", fetch));
    BOOST_TEST(may_call(g, "front_end", fetch));
    BOOST_TEST(!may_call(g, "gateway", fetch));

    // No certificate: refused everywhere internal, and nothing else is
    // the guard's business.
    BOOST_TEST(!may_call(g, "", fe_call));
    BOOST_TEST(!may_call(g, "", data));
    BOOST_TEST(may_call(g, "", "/"));
    BOOST_TEST(may_call(g, "", std::string(kin::k_health_path)));
}

// An identity from another cluster is no identity here.
BOOST_AUTO_TEST_CASE(another_clusters_identity_is_refused) {
    const auto g = guard();
    https::request req;
    req.method(boost::beast::http::verb::post);
    req.target(std::string(kin::forward::k_path));
    https::request_context ctx;
    ctx.tls = true;
    ctx.client_verified = true;
    ctx.client_uri_sans = {"kythira://kinesis/c2/7?roles=data"};
    BOOST_TEST((g.check(req, ctx).kind == layers::verdict_kind::no_identity));
}

// The node checks its own certificate at start: the right cluster, its
// node id, and every role it runs.
BOOST_AUTO_TEST_CASE(a_node_starts_only_with_its_own_identity) {
    raft::testing::certificate_authority ca;
    const auto front_end = role_set{role::front_end};
    const auto pem =
        cert_for(ca, layers::identity{.service = "kinesis",
                                      .cluster = "c1",
                                      .node_id = "7",
                                      .roles = role_set{role::gateway, role::front_end}});
    BOOST_TEST(!kin::own_identity_fault(pem, "c1", "7", front_end).has_value());
    BOOST_TEST(!kin::own_identity_fault(pem, "c1", "7", role_set{role::gateway, role::front_end})
                    .has_value());

    const auto fault = [&](std::string_view cluster, std::string_view node, role_set roles) {
        return kin::own_identity_fault(pem, cluster, node, roles).value_or("");
    };
    BOOST_TEST(fault("c2", "7", front_end).find("names no layer identity kythira://kinesis/c2") !=
               std::string::npos);
    BOOST_TEST(fault("c1", "8", front_end).find("is node 7, not 8") != std::string::npos);
    BOOST_TEST(fault("c1", "7", role_set{role::data}).find("not all of KINESIS_ROLES=data") !=
               std::string::npos);
    BOOST_TEST(kin::own_identity_fault("not a pem", "c1", "7", front_end).has_value());
}
