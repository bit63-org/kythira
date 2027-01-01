// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The per-cell certificate hierarchy (`.kiro/specs/fleet-cells/` task 4,
// CA half, Requirements 6.1-6.4): a regional root issuing an intermediate
// per cell and purpose, leaves that name their cell, verifiers that refuse
// another cell's storage roles but accept its VTEPs, a leaf that claims a
// cell its intermediate was not made for, leaf lifetimes and renewal at a
// third left, and storage role keys replaced every 30 days.

#define BOOST_TEST_MODULE ec2_cell_ca_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_cell_ca.hpp>

#include <raft/certificate_authority.hpp>
#include <raft/certificate_provider.hpp>

#include <chrono>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
using ec2::cell_cert_purpose;
using raft::testing::certificate_authority;
using std::chrono::hours;

namespace {

/// A regional root and the intermediates of the cells it was asked for.
struct region {
    certificate_authority root{
        raft::testing::ca_options{.subject = {.common_name = "Kythira EC2 regional root"}}};
    std::map<std::pair<ec2::cell_id, cell_cert_purpose>, certificate_authority> cas;

    explicit region(const std::vector<ec2::cell_id>& cells) {
        for (const auto& [cell, p] : ec2::cell_intermediates(cells)) {
            auto m = root.issue_intermediate(ec2::cell_intermediate_options(cell, p));
            cas.emplace(std::pair{cell, p},
                        certificate_authority::from_existing(m.certificate_pem, m.private_key_pem,
                                                             root.ca_chain_pem()));
        }
    }

    auto ca(ec2::cell_id cell, cell_cert_purpose p) -> certificate_authority& {
        return cas.at({cell, p});
    }

    auto leaf(ec2::cell_id cell, cell_cert_purpose p, const std::string& name) -> std::string {
        auto o = ec2::cell_leaf_options(cell, p, name);
        o.dns_names = {name};
        return ca(cell, p).issue(o).chain_pem;
    }

    auto verify(const std::string& chain, ec2::cell_id verifier, cell_cert_purpose p) -> int {
        return ec2::verify_cell_peer(chain, root.root_certificate_pem(), verifier, p);
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(names_and_policies) {
    BOOST_TEST(ec2::cell_uri(3, cell_cert_purpose::storage_role) ==
               "urn:kythira:ec2:cell:3:storage-role");
    std::set<std::string> oids;
    for (const auto p : ec2::k_cell_cert_purposes) {
        oids.insert(ec2::purpose_policy_oid(p));
        for (const ec2::cell_id cell : {0U, 1U, 2U, ec2::k_max_cell}) {
            oids.insert(ec2::cell_policy_oid(cell, p));
        }
    }
    BOOST_TEST(oids.size() == 4U * 5U);  // all distinct
    BOOST_TEST(ec2::cell_policy_oid(2, cell_cert_purpose::vtep) ==
               std::string(ec2::k_cell_policy_arc) + ".4.2");
    BOOST_TEST(ec2::required_peer_policy(2, cell_cert_purpose::storage_role) ==
               ec2::cell_policy_oid(2, cell_cert_purpose::storage_role));
    BOOST_TEST(ec2::required_peer_policy(2, cell_cert_purpose::vtep) ==
               ec2::purpose_policy_oid(cell_cert_purpose::vtep));
    BOOST_TEST(ec2::cell_intermediates({0, 5}).size() == 8U);
}

// Requirement 6.1: an intermediate per cell and purpose under the
// regional root, issuing leaves only.
BOOST_AUTO_TEST_CASE(the_root_issues_an_intermediate_per_cell_and_purpose) {
    region r({1, 2});
    BOOST_TEST(r.cas.size() == 8U);
    const auto o = ec2::cell_intermediate_options(2, cell_cert_purpose::vtep);
    BOOST_TEST(o.path_length == 0);
    BOOST_TEST(o.subject.common_name == "Kythira EC2 cell 2 vtep CA");
    const auto pem = r.ca(2, cell_cert_purpose::vtep).root_certificate_pem();
    BOOST_TEST((raft::testing::certificate_policy_oids(pem) ==
                std::vector<std::string>{ec2::purpose_policy_oid(cell_cert_purpose::vtep),
                                         ec2::cell_policy_oid(2, cell_cert_purpose::vtep)}));
}

// Requirement 6.2: storage roles accept only their own cell's peers;
// VTEPs accept every cell's.
BOOST_AUTO_TEST_CASE(same_cell_and_cross_cell_peers) {
    region r({1, 2});
    const auto storage_1 = r.leaf(1, cell_cert_purpose::storage_role, "hold-1.cell-1");
    const auto storage_2 = r.leaf(2, cell_cert_purpose::storage_role, "hold-1.cell-2");
    BOOST_TEST(r.verify(storage_1, 1, cell_cert_purpose::storage_role) == X509_V_OK);
    BOOST_TEST(r.verify(storage_2, 1, cell_cert_purpose::storage_role) != X509_V_OK);
    BOOST_TEST(r.verify(storage_2, 2, cell_cert_purpose::storage_role) == X509_V_OK);

    const auto server_2 = r.leaf(2, cell_cert_purpose::server_mtls, "server-7.cell-2");
    BOOST_TEST(r.verify(server_2, 2, cell_cert_purpose::server_mtls) == X509_V_OK);
    BOOST_TEST(r.verify(server_2, 1, cell_cert_purpose::server_mtls) != X509_V_OK);

    const auto vtep_2 = r.leaf(2, cell_cert_purpose::vtep, "vtep-7.cell-2");
    BOOST_TEST(r.verify(vtep_2, 1, cell_cert_purpose::vtep) == X509_V_OK);
    BOOST_TEST(r.verify(vtep_2, 2, cell_cert_purpose::vtep) == X509_V_OK);
    const auto net_1 = r.leaf(1, cell_cert_purpose::network_role, "net-3.cell-1");
    BOOST_TEST(r.verify(net_1, 2, cell_cert_purpose::network_role) == X509_V_OK);

    // A certificate of one purpose is no good for another, in any cell.
    BOOST_TEST(r.verify(storage_1, 1, cell_cert_purpose::vtep) != X509_V_OK);
    BOOST_TEST(r.verify(vtep_2, 2, cell_cert_purpose::storage_role) != X509_V_OK);
    // Nor is one from another region's root.
    certificate_authority other;
    BOOST_TEST(ec2::verify_cell_peer(storage_1, other.root_certificate_pem(), 1,
                                     cell_cert_purpose::storage_role) != X509_V_OK);
    BOOST_TEST(ec2::verify_cell_peer("", r.root.root_certificate_pem(), 1,
                                     cell_cert_purpose::storage_role) != X509_V_OK);
}

// A leaf cannot claim a cell its intermediate was not made for, and a CA
// outside the cell hierarchy cannot issue cell certificates.
BOOST_AUTO_TEST_CASE(a_leaf_cannot_claim_another_cell) {
    region r({1, 2});
    auto claims_2 = ec2::cell_leaf_options(2, cell_cert_purpose::storage_role, "hold-9");
    claims_2.dns_names = {"hold-9"};
    const auto forged = r.ca(1, cell_cert_purpose::storage_role).issue(claims_2).chain_pem;
    BOOST_TEST(r.verify(forged, 2, cell_cert_purpose::storage_role) != X509_V_OK);

    auto plain = r.root.issue_intermediate({});
    auto plain_ca = certificate_authority::from_existing(
        plain.certificate_pem, plain.private_key_pem, r.root.ca_chain_pem());
    auto o = ec2::cell_leaf_options(1, cell_cert_purpose::storage_role, "hold-9");
    o.dns_names = {"hold-9"};
    BOOST_TEST(r.verify(plain_ca.issue(o).chain_pem, 1, cell_cert_purpose::storage_role) !=
               X509_V_OK);
}

// Requirement 6.3: the spec's lifetimes, and renewal at a third left.
BOOST_AUTO_TEST_CASE(leaf_lifetimes_and_renewal) {
    const ec2::cell_ca_config c;
    BOOST_TEST((ec2::leaf_lifetime(c, cell_cert_purpose::server_mtls) == hours(24 * 7)));
    BOOST_TEST((ec2::leaf_lifetime(c, cell_cert_purpose::storage_role) == hours(24 * 3)));
    BOOST_TEST((ec2::leaf_lifetime(c, cell_cert_purpose::network_role) == hours(24 * 3)));
    BOOST_TEST((ec2::leaf_lifetime(c, cell_cert_purpose::vtep) == hours(24)));

    region r({1});
    auto o = ec2::cell_leaf_options(1, cell_cert_purpose::vtep, "vtep-1");
    o.dns_names = {"vtep-1"};
    const auto issued = r.ca(1, cell_cert_purpose::vtep).issue(o);
    const auto v = raft::testing::read_certificate_validity(issued.certificate_pem);
    BOOST_TEST((v.not_after - v.not_before == hours(24)));

    const std::chrono::system_clock::time_point t0{hours(1'000'000)};
    const auto end = t0 + hours(24);
    BOOST_TEST(!ec2::renewal_due(t0, end, t0));
    BOOST_TEST(!ec2::renewal_due(t0, end, t0 + hours(15)));
    BOOST_TEST(ec2::renewal_due(t0, end, t0 + hours(16)));
    BOOST_TEST(ec2::renewal_due(t0, end, end + hours(1)));
    BOOST_TEST(ec2::renewal_due(t0, t0, t0));  // a broken window renews
}

// Requirement 6.4: a storage role's key is replaced on the renewal at or
// after 30 days; other keys are kept.
BOOST_AUTO_TEST_CASE(storage_role_keys_rotate_every_30_days) {
    const std::chrono::system_clock::time_point key_made{hours(1'000'000)};
    const auto day = hours(24);
    auto plan = [&](cell_cert_purpose p, int days_in, int lifetime_days, int now_days) {
        const auto nb = key_made + (day * days_in);
        return ec2::plan_leaf_renewal(p, nb, nb + (day * lifetime_days), key_made,
                                      key_made + (day * now_days));
    };
    using plan_t = ec2::leaf_renewal_plan;
    // Too early to renew: nothing.
    BOOST_TEST((plan(cell_cert_purpose::storage_role, 0, 3, 1) == plan_t{}));
    // Renewing before 30 days keeps the key ...
    BOOST_TEST((plan(cell_cert_purpose::storage_role, 0, 3, 2) == plan_t{true, false}));
    BOOST_TEST((plan(cell_cert_purpose::storage_role, 27, 3, 29) == plan_t{true, false}));
    // ... at 30 days it makes a fresh one.
    BOOST_TEST((plan(cell_cert_purpose::storage_role, 28, 3, 30) == plan_t{true, true}));
    BOOST_TEST((plan(cell_cert_purpose::server_mtls, 90, 7, 96) == plan_t{true, false}));
    BOOST_TEST((plan(cell_cert_purpose::vtep, 90, 1, 91) == plan_t{true, false}));
    ec2::cell_ca_config weekly;
    weekly._storage_key_rotation = day * 7;
    const auto nb = key_made + (day * 6);
    BOOST_TEST(
        (ec2::plan_leaf_renewal(cell_cert_purpose::storage_role, nb, nb + (day * 3), key_made,
                                key_made + (day * 8), weekly) == plan_t{true, true}));

    // The fresh key goes through a CSR: the CA never sees it, and the
    // result verifies like any storage role certificate.
    region r({4});
    auto leaf = ec2::cell_leaf_options(4, cell_cert_purpose::storage_role, "hold-2.cell-4");
    leaf.dns_names = {"hold-2.cell-4"};
    const auto csr = raft::testing::generate_key_and_csr(leaf);
    auto so = ec2::cell_csr_options(4, cell_cert_purpose::storage_role);
    so.dns_names = {"hold-2.cell-4"};
    const auto signed_cert = r.ca(4, cell_cert_purpose::storage_role).sign_csr(csr.csr_pem, so);
    BOOST_TEST(signed_cert.private_key_pem.empty());
    BOOST_TEST(r.verify(signed_cert.chain_pem, 4, cell_cert_purpose::storage_role) == X509_V_OK);
    BOOST_TEST(r.verify(signed_cert.chain_pem, 3, cell_cert_purpose::storage_role) != X509_V_OK);
}
