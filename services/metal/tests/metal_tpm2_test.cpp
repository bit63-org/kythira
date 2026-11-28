// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 8 (Requirements 6.1 and 16.2): the TPM 2.0 decoders and the
// enrollment cryptography against structures a real TPM (swtpm) made.
//
// - The EKs, AKs, quotes, certify and signatures decode, names match
//   what tpm2-tools computed, and signatures verify (and fail when one
//   byte of the signed message changes).
// - MakeCredential/ActivateCredential round-trip for RSA and ECC
//   endorsement keys, and a credential tpm2_makecredential (an
//   independent implementation) made activates here: KDFa, KDFe and the
//   blob format agree. The live check against swtpm's own
//   ActivateCredential is metal_swtpm_enrollment (run when swtpm is
//   installed).
// - The simulated TPM produces the same structures.

#define BOOST_TEST_MODULE metal_tpm2_test

#include <boost/test/unit_test.hpp>

#include "metal_tpm_test_util.hpp"

#include <kythira/metal/simulated_tpm.hpp>
#include <kythira/metal/tpm2_crypto.hpp>
#include <kythira/metal/tpm2_wire.hpp>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace sw = kythira::metal::test::swtpm;
using kythira::metal::test::sha256;

BOOST_AUTO_TEST_CASE(endorsement_keys_decode) {
    const auto rsa = t2::parse_public(sw::ek_rsa_public);
    BOOST_REQUIRE_MESSAGE(rsa.ok(), rsa.error());
    BOOST_TEST(rsa->type == t2::alg::rsa);
    BOOST_TEST(rsa->rsa_modulus.size() == 256U);
    BOOST_TEST(rsa->symmetric.algorithm == t2::alg::aes);
    BOOST_TEST(rsa->symmetric.key_bits == 128U);
    BOOST_TEST(rsa->attributes == m::ek_template_attributes);
    BOOST_TEST(t2::credential_key_fault(*rsa).empty());

    const auto ecc = t2::parse_public(sw::ek_ecc_public);
    BOOST_REQUIRE_MESSAGE(ecc.ok(), ecc.error());
    BOOST_TEST(ecc->curve_id == t2::curve::nist_p256);
    BOOST_TEST(t2::credential_key_fault(*ecc).empty());
    // The simulated EK uses the TCG template's policy and attributes.
    m::simulated_tpm sim;
    BOOST_TEST(sim.ek_public().auth_policy == ecc->auth_policy);
    BOOST_TEST(sim.ek_public().attributes == ecc->attributes);
    BOOST_TEST(m::ek_hash(*ecc).size() == 32U);
}

BOOST_AUTO_TEST_CASE(attestation_key_names_match_tpm2_tools) {
    const auto ak = t2::parse_public(sw::ak_public);
    BOOST_REQUIRE(ak.ok());
    BOOST_TEST(t2::name_of(*ak) == sw::ak_name);
    BOOST_TEST(m::attestation_key_fault(*ak).empty());
    BOOST_TEST(ak->scheme == t2::alg::ecdsa);
    const auto rsa = t2::parse_public(sw::ak_rsa_public);
    BOOST_REQUIRE(rsa.ok());
    BOOST_TEST(t2::name_of(*rsa) == sw::ak_rsa_name);
    BOOST_TEST(m::attestation_key_fault(*rsa).empty());
    // Re-marshalling a decoded object gives back the bytes it came from.
    BOOST_TEST(t2::marshal_tpmt_public(*ak) == ak->marshaled);
    BOOST_TEST(t2::marshal_tpmt_public(*rsa) == rsa->marshaled);
}

BOOST_AUTO_TEST_CASE(quote_decodes_and_verifies) {
    const auto ak = t2::parse_public(sw::ak_public);
    const auto a = t2::parse_attest(sw::quote_attest);
    BOOST_REQUIRE_MESSAGE(a.ok(), a.error());
    BOOST_TEST(a->type == t2::st::attest_quote);
    BOOST_TEST(a->extra_data == sw::nonce);
    BOOST_REQUIRE(a->selection.size() == 1U);
    BOOST_TEST(a->selection[0].hash == t2::alg::sha256);
    BOOST_TEST((a->selection[0].pcrs == std::vector<unsigned>{0, 2, 7, 11, 15}));
    const auto s = t2::parse_signature(sw::quote_signature);
    BOOST_REQUIRE(s.ok());
    BOOST_TEST(s->sig_alg == t2::alg::ecdsa);
    const auto v = t2::verify_signature(*ak, *s, a->marshaled);
    BOOST_REQUIRE(v.ok());
    BOOST_TEST(*v);
    auto tampered = a->marshaled;
    tampered.back() ^= 1U;
    BOOST_TEST(!*t2::verify_signature(*ak, *s, tampered));

    const auto rsa_ak = t2::parse_public(sw::ak_rsa_public);
    const auto ra = t2::parse_attest(sw::quote_rsa_attest);
    const auto rs = t2::parse_signature(sw::quote_rsa_signature);
    BOOST_REQUIRE(ra.ok() && rs.ok());
    BOOST_TEST(rs->sig_alg == t2::alg::rsassa);
    BOOST_TEST(*t2::verify_signature(*rsa_ak, *rs, ra->marshaled));
    // The ECDSA AK's signature does not pass for the RSA key.
    BOOST_TEST(!t2::verify_signature(*rsa_ak, *s, a->marshaled).ok());
}

BOOST_AUTO_TEST_CASE(pcr_values_follow_the_measurements) {
    BOOST_TEST(sw::pcr11 == m::measured_value({sha256("kythira host image uki .linux"),
                                               sha256("kythira host image uki .initrd")}));
    BOOST_TEST(sw::pcr15 == m::provisioning_pcr_value(sw::provisioning_file));
    BOOST_TEST(sw::pcr0 == m::measured_value({sha256("platform firmware 1.2.3")}));
}

BOOST_AUTO_TEST_CASE(certify_names_the_tls_key) {
    const auto ak = t2::parse_public(sw::ak_public);
    const auto key = t2::parse_public(sw::tls_public);
    BOOST_REQUIRE(key.ok());
    BOOST_TEST(m::tls_key_fault(*key).empty());
    const auto a = t2::parse_attest(sw::certify_attest);
    BOOST_REQUIRE_MESSAGE(a.ok(), a.error());
    BOOST_TEST(a->type == t2::st::attest_certify);
    BOOST_TEST(a->certified_name == t2::name_of(*key));
    BOOST_TEST(
        *t2::verify_signature(*ak, *t2::parse_signature(sw::certify_signature), a->marshaled));
}

BOOST_AUTO_TEST_CASE(tpm2_tools_credential_activates_here) {
    // tpm2_makecredential -T none made this for the derived soft EK.
    auto key = kythira::metal::test::soft_ek_key();
    const auto ek = m::ecc_public_area(key.get(), m::ek_template_attributes);
    BOOST_TEST(ek.ecc_x == sw::soft_ek_x);
    const auto got = t2::activate_credential(key.get(), ek, sw::ak_name, sw::soft_id_object,
                                             sw::soft_encrypted_secret);
    BOOST_REQUIRE_MESSAGE(got.ok(), got.error());
    BOOST_TEST(*got == sw::credential);
    // Another name: the outer HMAC refuses.
    BOOST_TEST(!t2::activate_credential(key.get(), ek, sw::ak_rsa_name, sw::soft_id_object,
                                        sw::soft_encrypted_secret)
                    .ok());
}

namespace {

auto rsa_ek() -> std::pair<t2::pkey_ptr, t2::public_area> {
    t2::pkey_ptr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048)));
    BIGNUM* n = nullptr;
    BOOST_REQUIRE(EVP_PKEY_get_bn_param(key.get(), "n", &n) == 1);
    t2::public_area p;
    p.type = t2::alg::rsa;
    p.name_alg = t2::alg::sha256;
    p.attributes = m::ek_template_attributes;
    p.symmetric = {t2::alg::aes, 128, t2::alg::cfb};
    p.rsa_bits = 2048;
    p.rsa_modulus.resize(256);
    BN_bn2binpad(n, p.rsa_modulus.data(), 256);
    BN_free(n);
    p.marshaled = t2::marshal_tpmt_public(p);
    return {std::move(key), p};
}

}  // namespace

BOOST_AUTO_TEST_CASE(credential_round_trips) {
    const t2::bytes secret(32, 0x5a);
    const auto name = sw::ak_name;
    // ECC EK.
    auto ecc_key = m::simulated_tpm::new_p256();
    const auto ecc = m::ecc_public_area(ecc_key.get(), m::ek_template_attributes);
    auto c = t2::make_credential(ecc, name, secret);
    BOOST_REQUIRE_MESSAGE(c.ok(), c.error());
    auto got = t2::activate_credential(ecc_key.get(), ecc, name, c->id_object, c->encrypted_secret);
    BOOST_REQUIRE_MESSAGE(got.ok(), got.error());
    BOOST_TEST(*got == secret);
    // RSA EK, with a seeded random so the seed is reproducible.
    auto [rsa_key, rsa] = rsa_ek();
    c = t2::make_credential(rsa, name, secret);
    BOOST_REQUIRE_MESSAGE(c.ok(), c.error());
    got = t2::activate_credential(rsa_key.get(), rsa, name, c->id_object, c->encrypted_secret);
    BOOST_REQUIRE_MESSAGE(got.ok(), got.error());
    BOOST_TEST(*got == secret);
    // Any bit flipped in the blob is refused, never a wrong secret.
    for (std::size_t i = 2; i < c->id_object.size(); ++i) {
        auto bad = c->id_object;
        bad[i] ^= 0x01;
        const auto r = t2::activate_credential(rsa_key.get(), rsa, name, bad, c->encrypted_secret);
        BOOST_TEST(!r.ok());
    }
    // Wrong key: refused.
    BOOST_TEST(
        !t2::activate_credential(ecc_key.get(), ecc, name, c->id_object, c->encrypted_secret).ok());
}

BOOST_AUTO_TEST_CASE(make_credential_refuses_unusable_input) {
    auto key = m::simulated_tpm::new_p256();
    // A signing key cannot protect a credential.
    const auto signer = m::ecc_public_area(key.get(), m::ak_attributes);
    BOOST_TEST(!t2::make_credential(signer, sw::ak_name, t2::bytes(32, 1)).ok());
    const auto ek = m::ecc_public_area(key.get(), m::ek_template_attributes);
    BOOST_TEST(!t2::make_credential(ek, sw::ak_name, t2::bytes(33, 1)).ok());
    BOOST_TEST(!t2::make_credential(ek, sw::ak_name, {}).ok());
    BOOST_TEST(!t2::make_credential(ek, t2::bytes{0x00, 0x0b, 0x01}, t2::bytes(32, 1)).ok());
    // A point off the curve does not load.
    auto off = ek;
    off.ecc_y.back() ^= 1U;
    off.marshaled = t2::marshal_tpmt_public(off);
    BOOST_TEST(!t2::make_credential(off, sw::ak_name, t2::bytes(32, 1)).ok());
}

BOOST_AUTO_TEST_CASE(decoders_refuse_malformed_structures) {
    auto pub = sw::ak_public;
    pub.push_back(0);
    BOOST_TEST(!t2::parse_public(pub).ok());  // size field disagrees
    BOOST_TEST(!t2::parse_public(t2::bytes{0x00}).ok());
    BOOST_TEST(
        !t2::parse_tpmt_public(t2::bytes(sw::ak_public.begin() + 2, sw::ak_public.end() - 1)).ok());
    auto attest = sw::quote_attest;
    attest[0] = 0;  // not TPM_GENERATED_VALUE
    BOOST_TEST(!t2::parse_attest(attest).ok());
    attest = sw::quote_attest;
    attest.push_back(0);
    BOOST_TEST(!t2::parse_attest(attest).ok());
    BOOST_TEST(!t2::parse_signature(t2::bytes{0x00, 0x18, 0x00, 0x0b}).ok());
    BOOST_TEST(!t2::parse_signature(t2::bytes{0x00, 0x1a, 0x00, 0x0b}).ok());  // ECDAA
    // A keyed-hash object is neither RSA nor ECC.
    BOOST_TEST(!t2::parse_tpmt_public(t2::bytes{0x00, 0x08, 0x00, 0x0b, 0, 0, 0, 0, 0, 0}).ok());
}

BOOST_AUTO_TEST_CASE(kdfa_matches_its_definition) {
    // KDFa with HMAC-SHA256 for one block, written out by hand.
    const t2::bytes key(32, 0x11);
    const t2::bytes u{1, 2, 3};
    const auto got = t2::kdfa(t2::alg::sha256, key, "STORAGE", u, {}, 128);
    t2::bytes block{0, 0, 0, 1, 'S', 'T', 'O', 'R', 'A', 'G', 'E', 0, 1, 2, 3, 0, 0, 0, 128};
    auto want = t2::hmac(t2::alg::sha256, key, block);
    want.resize(16);
    BOOST_TEST(got == want);
    // Two blocks for 512 bits; the second uses counter 2.
    BOOST_TEST(t2::kdfa(t2::alg::sha256, key, "X", {}, {}, 512).size() == 64U);
}
