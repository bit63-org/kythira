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

#include <raft/layer_revocation.hpp>

#include <openssl/pem.h>
#include <openssl/x509.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <unistd.h>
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

auto issue_for(raft::testing::certificate_authority& ca, const layers::identity& who)
    -> raft::testing::pem_material {
    raft::testing::leaf_certificate_options leaf;
    leaf.subject.common_name = "node-" + who.node_id;
    auto csr = raft::testing::generate_key_and_csr(leaf);
    raft::testing::csr_signing_options o;
    o.dns_names = {"localhost"};
    layers::add_layer_identity(o, who);
    return ca.sign_csr(csr.csr_pem, o);
}

auto cert_for(raft::testing::certificate_authority& ca, const layers::identity& who)
    -> std::string {
    return issue_for(ca, who).chain_pem;
}

using x509_ptr = std::unique_ptr<X509, decltype(&X509_free)>;

/// The leaf of a PEM chain.
auto leaf_of(const std::string& pem) -> x509_ptr {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    x509_ptr cert(PEM_read_bio_X509(bio, nullptr, nullptr, nullptr), &X509_free);
    BIO_free(bio);
    return cert;
}

auto data_node(std::string id) -> layers::identity {
    return layers::identity{.service = "kinesis",
                            .cluster = "c1",
                            .node_id = std::move(id),
                            .roles = role_set{role::data}};
}

/// A file under the test's temporary directory, replaced the way a CA's
/// publisher does: written beside it, then renamed over it.
void replace_file(const std::filesystem::path& path, const std::string& text) {
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out << text;
    }
    std::filesystem::rename(tmp, path);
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

// Task 3, Requirement 7.1's second half: a Raft peer is the data node its
// certificate names, in this cluster. A gateway or front end of the same CA,
// a data node speaking as another, or another cluster's data node is not.
BOOST_AUTO_TEST_CASE(only_the_named_data_node_speaks_raft) {
    raft::testing::certificate_authority ca;
    const auto two = leaf_of(cert_for(ca, data_node("2")));
    BOOST_TEST(kin::raft_peer_allowed(two.get(), "c1", "2"));
    BOOST_TEST(!kin::raft_peer_allowed(two.get(), "c1", "3"));
    BOOST_TEST(!kin::raft_peer_allowed(two.get(), "c2", "2"));
    BOOST_TEST(!kin::raft_peer_allowed(nullptr, "c1", "2"));
    const auto front_end =
        leaf_of(cert_for(ca, layers::identity{.service = "kinesis",
                                              .cluster = "c1",
                                              .node_id = "2",
                                              .roles = role_set{role::gateway, role::front_end}}));
    BOOST_TEST(!kin::raft_peer_allowed(front_end.get(), "c1", "2"));
    // A co-located node holds data among its roles: it is a Raft member.
    const auto all = leaf_of(cert_for(
        ca, layers::identity{
                .service = "kinesis", .cluster = "c1", .node_id = "2", .roles = role_set::all()}));
    BOOST_TEST(kin::raft_peer_allowed(all.get(), "c1", "2"));
    // DynamoDB's data node 2 in the same cluster is not Kinesis's.
    const auto ddb = leaf_of(cert_for(ca, layers::identity{.service = "dynamodb",
                                                           .cluster = "c1",
                                                           .node_id = "2",
                                                           .roles = role_set{role::data}}));
    BOOST_TEST(!kin::raft_peer_allowed(ddb.get(), "c1", "2"));
    // The revocation hook has the last word.
    BOOST_TEST(!kin::raft_peer_allowed(two.get(), "c1", "2", [](X509*) { return true; }));
}

// Requirement 7.5: the CA's CRL names what no listener accepts, read again
// when the file is replaced; a CRL the peers' CA did not sign is refused at
// start and, later, leaves the last good list in place.
BOOST_AUTO_TEST_CASE(a_revoked_identity_is_refused_once_the_crl_names_it) {
    raft::testing::certificate_authority ca;
    raft::testing::certificate_authority other;
    const auto two = issue_for(ca, data_node("2"));
    const auto three = issue_for(ca, data_node("3"));
    const auto dir =
        std::filesystem::temp_directory_path() / ("kinesis-crl-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const auto path = dir / "layers.crl";
    replace_file(path, ca.crl_pem());

    std::vector<std::string> warnings;
    const layers::revocation_list crl(path.string(), ca.root_certificate_pem(),
                                      std::chrono::milliseconds{0},
                                      [&](const std::string& m) { warnings.push_back(m); });
    const auto leaf_two = leaf_of(two.chain_pem);
    const auto leaf_three = leaf_of(three.chain_pem);
    BOOST_TEST(crl.size() == 0U);
    BOOST_TEST(!crl.revoked(leaf_two.get()));

    ca.revoke(two);
    replace_file(path, ca.crl_pem());
    BOOST_TEST(crl.revoked(leaf_two.get()));
    BOOST_TEST(crl.revoked(layers::certificate_serial(leaf_two.get())));
    BOOST_TEST(!crl.revoked(leaf_three.get()));
    BOOST_TEST(kin::raft_peer_allowed(leaf_three.get(), "c1", "3",
                                      [&](X509* c) { return crl.revoked(c); }));
    BOOST_TEST(!kin::raft_peer_allowed(leaf_two.get(), "c1", "2",
                                       [&](X509* c) { return crl.revoked(c); }));

    // The same serial text the HTTPS server reports for a client.
    BOOST_TEST(layers::certificate_serial(leaf_two.get()) ==
               kythira::https::detail::serial_hex(leaf_two.get()));

    // A CRL from another CA replaces nothing: the last good list stays, and
    // the fault is reported once.
    replace_file(path, other.crl_pem());
    BOOST_TEST(crl.revoked(leaf_two.get()));
    BOOST_TEST(crl.revoked(leaf_two.get()));
    BOOST_TEST(warnings.size() == 1U);
    BOOST_TEST(warnings.front().find("not signed by a certificate in the CA bundle") !=
               std::string::npos);

    // At start, the same faults refuse the list.
    BOOST_CHECK_THROW(layers::revocation_list(path.string(), ca.root_certificate_pem()),
                      std::invalid_argument);
    replace_file(path, "");
    BOOST_CHECK_THROW(layers::revocation_list(path.string(), ca.root_certificate_pem()),
                      std::invalid_argument);
    BOOST_CHECK_THROW(
        layers::revocation_list((dir / "missing.crl").string(), ca.root_certificate_pem()),
        std::invalid_argument);
    std::filesystem::remove_all(dir);
}
