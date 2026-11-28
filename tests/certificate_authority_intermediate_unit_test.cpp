// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Intermediate CAs, certificate policies and the bootstrap identity
// hierarchy (.kiro/specs/az-cold-start/ Requirements 3.4 and 9.4; task 8).

#define BOOST_TEST_MODULE certificate_authority_intermediate_unit_test
#include <boost/test/unit_test.hpp>

#include <raft/bootstrap_identity.hpp>
#include <raft/certificate_authority.hpp>
#include <raft/certificate_provider.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace raft::testing;
namespace bs = raft::testing::bootstrap;

namespace {

using days = std::chrono::days;

struct x509_free {
    void operator()(X509* p) const noexcept { X509_free(p); }
};
using x509_ptr = std::unique_ptr<X509, x509_free>;

auto parse_bundle(const std::string& pem) -> std::vector<x509_ptr> {
    std::vector<x509_ptr> out;
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    while (X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
        out.emplace_back(cert);
    }
    BIO_free(bio);
    ERR_clear_error();
    return out;
}

auto leaf_for(std::string name) -> leaf_certificate_options {
    leaf_certificate_options o;
    o.subject.common_name = name;
    o.dns_names = {std::move(name)};
    return o;
}

// Verifies `chain_pem` (leaf first) against `root_pem` as the only trust
// anchor. With `required_policy`, the chain must carry that policy
// throughout (X509_V_FLAG_EXPLICIT_POLICY). Returns the OpenSSL error.
auto verify(const std::string& chain_pem, const std::string& root_pem,
            std::optional<std::string> required_policy = std::nullopt) -> int {
    auto chain = parse_bundle(chain_pem);
    auto roots = parse_bundle(root_pem);
    BOOST_REQUIRE(!chain.empty());
    BOOST_REQUIRE_EQUAL(roots.size(), 1U);
    X509_STORE* store = X509_STORE_new();
    X509_STORE_add_cert(store, roots.front().get());
    STACK_OF(X509)* untrusted = sk_X509_new_null();
    for (std::size_t i = 1; i < chain.size(); ++i) {
        sk_X509_push(untrusted, chain[i].get());
    }
    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, store, chain.front().get(), untrusted);
    if (required_policy) {
        X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(ctx);
        X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_POLICY_CHECK | X509_V_FLAG_EXPLICIT_POLICY);
        ASN1_OBJECT* oid = OBJ_txt2obj(required_policy->c_str(), 1);
        X509_VERIFY_PARAM_add0_policy(param, oid);
    }
    const int ok = X509_verify_cert(ctx);
    const int err = ok == 1 ? X509_V_OK : X509_STORE_CTX_get_error(ctx);
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    X509_STORE_free(store);
    ERR_clear_error();
    return err;
}

// A hierarchy as task 8 builds it: an offline root, the online and the
// bootstrap intermediates rebuilt from their exported material.
struct hierarchy {
    certificate_authority root{bs::root_options()};
    pem_material online_material = root.issue_intermediate(bs::online_intermediate_options());
    pem_material bootstrap_material = root.issue_intermediate(bs::bootstrap_intermediate_options());
    certificate_authority online = certificate_authority::from_existing(
        online_material.certificate_pem, online_material.private_key_pem, root.ca_chain_pem());
    certificate_authority bootstrap = certificate_authority::from_existing(
        bootstrap_material.certificate_pem, bootstrap_material.private_key_pem,
        root.ca_chain_pem());
};

}  // namespace

BOOST_AUTO_TEST_SUITE(intermediates)

BOOST_AUTO_TEST_CASE(a_leaf_from_an_intermediate_verifies_to_the_root) {
    certificate_authority root;
    auto inter = root.issue_intermediate({});
    BOOST_TEST(parse_bundle(inter.chain_pem).size() == 2U);
    BOOST_TEST(verify(inter.chain_pem, root.root_certificate_pem()) == X509_V_OK);

    auto ca = certificate_authority::from_existing(inter.certificate_pem, inter.private_key_pem,
                                                   root.ca_chain_pem());
    BOOST_TEST(ca.root_certificate_pem() == inter.certificate_pem);
    BOOST_TEST(ca.ca_chain_pem() == inter.certificate_pem + root.root_certificate_pem());

    auto leaf = ca.issue(leaf_for("svc.example"));
    BOOST_TEST(parse_bundle(leaf.chain_pem).size() == 3U);
    BOOST_TEST(verify(leaf.chain_pem, root.root_certificate_pem()) == X509_V_OK);

    auto csr = generate_key_and_csr(leaf_for("csr.example"));
    auto signed_csr = ca.sign_csr(csr.csr_pem, {.dns_names = {"csr.example"}});
    BOOST_TEST(verify(signed_csr.chain_pem, root.root_certificate_pem()) == X509_V_OK);
}

BOOST_AUTO_TEST_CASE(path_length_zero_stops_a_further_intermediate) {
    certificate_authority root;
    auto inter = root.issue_intermediate({.path_length = 0});
    auto ca = certificate_authority::from_existing(inter.certificate_pem, inter.private_key_pem,
                                                   root.ca_chain_pem());
    // A distinct subject: a self-issued CA certificate (same issuer and
    // subject name) does not count toward the path length (RFC 5280 6.1.4).
    auto sub = ca.issue_intermediate({.subject = {.common_name = "Sub CA"}, .validity = days{30}});
    auto sub_ca = certificate_authority::from_existing(sub.certificate_pem, sub.private_key_pem,
                                                       ca.ca_chain_pem());
    auto leaf = sub_ca.issue(leaf_for("deep.example"));
    BOOST_TEST(verify(leaf.chain_pem, root.root_certificate_pem()) ==
               X509_V_ERR_PATH_LENGTH_EXCEEDED);

    // One more level allowed: the same shape verifies.
    auto inter1 = root.issue_intermediate({.path_length = 1});
    auto ca1 = certificate_authority::from_existing(inter1.certificate_pem, inter1.private_key_pem,
                                                    root.ca_chain_pem());
    auto sub1 =
        ca1.issue_intermediate({.subject = {.common_name = "Sub CA"}, .validity = days{30}});
    auto sub1_ca = certificate_authority::from_existing(sub1.certificate_pem, sub1.private_key_pem,
                                                        ca1.ca_chain_pem());
    BOOST_TEST(verify(sub1_ca.issue(leaf_for("deep.example")).chain_pem,
                      root.root_certificate_pem()) == X509_V_OK);
}

BOOST_AUTO_TEST_CASE(an_intermediate_cannot_outlive_its_issuer) {
    certificate_authority root({.validity = days{30}});
    BOOST_CHECK_THROW((void)root.issue_intermediate({.validity = days{31}}), std::invalid_argument);
    BOOST_CHECK_NO_THROW((void)root.issue_intermediate({.validity = days{29}}));
    BOOST_CHECK_THROW((void)root.issue_intermediate({.path_length = -1}), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(from_existing_checks_the_issuer_chain) {
    certificate_authority root;
    certificate_authority other;
    auto inter = root.issue_intermediate({});
    BOOST_CHECK_THROW((void)certificate_authority::from_existing(
                          inter.certificate_pem, inter.private_key_pem, other.ca_chain_pem()),
                      std::invalid_argument);
    BOOST_CHECK_THROW((void)certificate_authority::from_existing(inter.certificate_pem,
                                                                 inter.private_key_pem, ""),
                      std::invalid_argument);
    BOOST_CHECK_THROW(
        (void)certificate_authority::from_existing(inter.certificate_pem, inter.private_key_pem,
                                                   "-----BEGIN CERTIFICATE-----\nnope\n"
                                                   "-----END CERTIFICATE-----\n"),
        std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(an_external_intermediate_key_signs_through_the_callback) {
    certificate_authority root;
    auto inter = root.issue_intermediate({});
    BIO* bio = BIO_new_mem_buf(inter.private_key_pem.data(),
                               static_cast<int>(inter.private_key_pem.size()));
    std::shared_ptr<EVP_PKEY> key(PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr),
                                  EVP_PKEY_free);
    BIO_free(bio);
    BOOST_REQUIRE(key);
    external_ca_key ext{.sign = [key](std::span<const std::uint8_t> digest) {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key.get(), nullptr);
        EVP_PKEY_sign_init(ctx);
        std::size_t len = 0;
        EVP_PKEY_sign(ctx, nullptr, &len, digest.data(), digest.size());
        std::vector<std::uint8_t> sig(len);
        EVP_PKEY_sign(ctx, sig.data(), &len, digest.data(), digest.size());
        sig.resize(len);
        EVP_PKEY_CTX_free(ctx);
        return sig;
    }};
    auto ca = certificate_authority::from_external(inter.certificate_pem, ext, root.ca_chain_pem());
    auto leaf = ca.issue(leaf_for("token.example"));
    BOOST_TEST(verify(leaf.chain_pem, root.root_certificate_pem()) == X509_V_OK);
    certificate_authority other;
    BOOST_CHECK_THROW((void)certificate_authority::from_external(inter.certificate_pem, ext,
                                                                 other.ca_chain_pem()),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(an_offline_root_signs_an_intermediate_csr_without_its_key) {
    certificate_authority root(bs::root_options());
    auto opts = leaf_for("cluster-intermediate");
    opts.subject.common_name = "Cluster Online Intermediate";
    auto csr = generate_key_and_csr(opts);
    auto signed_inter = root.sign_intermediate_csr(csr.csr_pem, bs::online_intermediate_options());
    BOOST_TEST(signed_inter.private_key_pem.empty());
    BOOST_TEST(verify(signed_inter.chain_pem, root.root_certificate_pem()) == X509_V_OK);

    // The cluster pairs the certificate with the key it kept.
    auto ca = certificate_authority::from_existing(signed_inter.certificate_pem,
                                                   csr.private_key_pem, root.ca_chain_pem());
    BOOST_TEST(verify(ca.issue(leaf_for("leaf.example")).chain_pem, root.root_certificate_pem()) ==
               X509_V_OK);

    BOOST_CHECK_THROW((void)root.sign_intermediate_csr("garbage", {}), std::invalid_argument);
    auto tampered = csr.csr_pem;
    tampered[tampered.size() / 2] = tampered[tampered.size() / 2] == 'A' ? 'B' : 'A';
    BOOST_CHECK_THROW((void)root.sign_intermediate_csr(tampered, {}), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(an_intermediate_can_be_revoked_by_its_issuer) {
    certificate_authority root;
    auto inter = root.issue_intermediate({});
    BOOST_CHECK_NO_THROW(root.revoke(inter));
    BOOST_TEST(root.crl_pem().find("BEGIN X509 CRL") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(policies)

BOOST_AUTO_TEST_CASE(policy_oids_round_trip_on_leaves_and_intermediates) {
    certificate_authority root;
    auto inter = root.issue_intermediate({.policy_oids = {"2.25.7", "1.3.6.1.4.1.99999.1"}});
    BOOST_TEST(certificate_policy_oids(inter.certificate_pem) ==
                   (std::vector<std::string>{"2.25.7", "1.3.6.1.4.1.99999.1"}),
               boost::test_tools::per_element());
    auto leaf_opts = leaf_for("p.example");
    leaf_opts.policy_oids = {"2.25.7"};
    BOOST_TEST(certificate_policy_oids(root.issue(leaf_opts).certificate_pem) ==
                   std::vector<std::string>{"2.25.7"},
               boost::test_tools::per_element());
    BOOST_TEST(
        certificate_policy_oids(root.issue(leaf_for("none.example")).certificate_pem).empty());
    BOOST_CHECK_THROW((void)certificate_policy_oids("not pem"), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(malformed_policy_oids_are_refused) {
    certificate_authority root;
    for (const std::string bad : {"", "anyPolicy", "1", "3.1", "1..2", "1.2.", ".1.2", "01.2",
                                  "1.02", "1.2a", "1,2", "1.2,URI:x"}) {
        auto opts = leaf_for("bad.example");
        opts.policy_oids = {bad};
        BOOST_CHECK_THROW((void)root.issue(opts), std::invalid_argument);
        BOOST_CHECK_THROW((void)root.issue_intermediate({.policy_oids = {bad}}),
                          std::invalid_argument);
    }
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(bootstrap_identity)

BOOST_AUTO_TEST_CASE(the_hierarchy_has_the_lifetimes_of_requirement_9_4) {
    hierarchy h;
    auto lifetime = [](const std::string& pem) {
        const auto v = read_certificate_validity(pem);
        return std::chrono::duration_cast<days>(v.not_after - v.not_before);
    };
    BOOST_TEST(lifetime(h.root.root_certificate_pem()).count() == bs::root_validity.count());
    BOOST_TEST(lifetime(h.online_material.certificate_pem).count() == 365);
    BOOST_TEST(lifetime(h.bootstrap_material.certificate_pem).count() ==
               bs::bootstrap_intermediate_validity.count());
    auto identity = h.bootstrap.issue(bs::identity_options(leaf_for("hsm-1.bootstrap")));
    BOOST_TEST(lifetime(identity.certificate_pem).count() == 400);
}

BOOST_AUTO_TEST_CASE(identity_certificates_carry_the_policy_and_verify_under_it) {
    hierarchy h;
    const auto& root = h.root.root_certificate_pem();
    auto identity = h.bootstrap.issue(bs::identity_options(leaf_for("ca-1.bootstrap")));
    auto ordinary = h.online.issue(leaf_for("s3.example"));

    BOOST_TEST(bs::is_bootstrap_identity(identity.certificate_pem));
    BOOST_TEST(!bs::is_bootstrap_identity(ordinary.certificate_pem));
    BOOST_TEST(bs::is_bootstrap_identity(h.bootstrap_material.certificate_pem));
    BOOST_TEST(!bs::is_bootstrap_identity(h.online_material.certificate_pem));

    // Both verify to the root as ordinary chains.
    BOOST_TEST(verify(identity.chain_pem, root) == X509_V_OK);
    BOOST_TEST(verify(ordinary.chain_pem, root) == X509_V_OK);

    // A verifier that requires the bootstrap policy takes only the
    // bootstrap chain.
    const std::string oid{bs::policy_oid};
    BOOST_TEST(verify(identity.chain_pem, root, oid) == X509_V_OK);
    BOOST_TEST(verify(ordinary.chain_pem, root, oid) != X509_V_OK);

    // A policy-bearing leaf from the online intermediate does not pass a
    // policy-requiring verifier: the intermediate lacks the policy.
    auto smuggled = leaf_for("smuggled.example");
    smuggled.policy_oids = {oid};
    BOOST_TEST(verify(h.online.issue(smuggled).chain_pem, root, oid) != X509_V_OK);

    auto csr = generate_key_and_csr(leaf_for("kms-1.bootstrap"));
    auto from_csr =
        h.bootstrap.sign_csr(csr.csr_pem, bs::identity_csr_options({.dns_names = {"kms-1"}}));
    BOOST_TEST(bs::is_bootstrap_identity(from_csr.certificate_pem));
    BOOST_TEST(verify(from_csr.chain_pem, root, oid) == X509_V_OK);
}

BOOST_AUTO_TEST_CASE(identity_certificates_are_kept_to_raft_unseal_and_ca_traffic) {
    hierarchy h;
    auto identity = h.bootstrap.issue(bs::identity_options(leaf_for("hsm-2.bootstrap")));
    auto ordinary = h.online.issue(leaf_for("sqs.example"));
    using bs::channel;
    for (auto on : {channel::raft, channel::unseal, channel::ca}) {
        BOOST_TEST(bs::accepted_on(identity.certificate_pem, on));
        BOOST_TEST(bs::accepted_on(ordinary.certificate_pem, on));
    }
    BOOST_TEST(!bs::accepted_on(identity.certificate_pem, channel::other));
    BOOST_TEST(bs::accepted_on(ordinary.certificate_pem, channel::other));
}

BOOST_AUTO_TEST_CASE(identity_options_do_not_duplicate_the_policy) {
    auto once = bs::identity_options(leaf_for("x"));
    auto twice = bs::identity_options(once);
    BOOST_TEST(twice.policy_oids.size() == 1U);
    BOOST_TEST(twice.server_auth);
    BOOST_TEST(twice.client_auth);
}

BOOST_AUTO_TEST_CASE(renewal_falls_due_at_a_third_left_and_three_months_left) {
    using std::chrono::system_clock;
    const auto t0 = system_clock::from_time_t(1'800'000'000);
    const certificate_validity identity{.not_before = t0, .not_after = t0 + days{400}};
    BOOST_TEST(!bs::renewal_due(identity, t0));
    BOOST_TEST(!bs::renewal_due(identity, t0 + days{266}));  // 134 left > 133.3
    BOOST_TEST(bs::renewal_due(identity, t0 + days{267}));   // 133 left
    BOOST_TEST(bs::renewal_due(identity, t0 + days{401}));
    BOOST_TEST(bs::renewal_due({.not_before = t0, .not_after = t0}, t0));

    const certificate_validity online{.not_before = t0, .not_after = t0 + days{365}};
    BOOST_TEST(!bs::online_intermediate_renewal_due(online, t0 + days{275}));
    BOOST_TEST(bs::online_intermediate_renewal_due(online, t0 + days{276}));
}

BOOST_AUTO_TEST_SUITE_END()
