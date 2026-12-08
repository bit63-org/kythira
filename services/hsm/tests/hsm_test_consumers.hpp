// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The consumer scenario core's wrapper, kythira::pkcs11::module, runs on
// any backend (.kiro/specs/virtual-hsm/ task 12, and
// .kiro/specs/hsm-independent-layers/ task 5): what the CA, IAM's OIDC
// issuer, Kinesis and the KMS do with a token (key pairs of every
// common-subset spec, lookup by URI, every signature scheme verified with
// OpenSSL, RSA-OAEP and envelope sealing of data keys, a CA whose root key
// is on the token, RS256 and ES256 JWS), with the OpenSSL helpers that
// check it. hsm_pkcs11_module_test runs it on three backends;
// hsm_split_consumers_test on co-located and remote crypto nodes of a
// split layout.

#include <raft/certificate_authority.hpp>
#include <raft/certificate_provider.hpp>
#include <raft/jwt.hpp>
#include <raft/pkcs11_envelope.hpp>
#include <raft/pkcs11_module.hpp>
#include <raft/pkcs11_signing_key.hpp>
#include <raft/pkcs11_uri.hpp>

#include <boost/json.hpp>
#include <boost/test/unit_test.hpp>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::hsm::test {

namespace p11 = kythira::pkcs11;
namespace rt = raft::testing;

// ── OpenSSL: the software half of the common subset ─────────────────────

struct pkey_free {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct ctx_free {
    void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_free>;
using ctx_ptr = std::unique_ptr<EVP_PKEY_CTX, ctx_free>;

inline auto to_pkey(const p11::public_key_info& k) -> pkey_ptr {
    std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(OSSL_PARAM_BLD_new(),
                                                                        &OSSL_PARAM_BLD_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> n(nullptr, &BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> e(nullptr, &BN_free);
    const char* type = "RSA";
    if (k.key_type == CKK_RSA) {
        n.reset(BN_bin2bn(k.modulus.data(), static_cast<int>(k.modulus.size()), nullptr));
        e.reset(BN_bin2bn(k.public_exponent.data(), static_cast<int>(k.public_exponent.size()),
                          nullptr));
        BOOST_REQUIRE(OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) == 1);
        BOOST_REQUIRE(OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e.get()) == 1);
    } else {
        type = "EC";
        const bool p256 = std::ranges::equal(k.ec_params, p11::detail::p256_params);
        BOOST_REQUIRE(OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                                      p256 ? "P-256" : "P-384", 0) == 1);
        BOOST_REQUIRE(OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                                       k.ec_point.data(), k.ec_point.size()) == 1);
    }
    std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(
        OSSL_PARAM_BLD_to_param(bld.get()), &OSSL_PARAM_free);
    ctx_ptr ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
    EVP_PKEY* raw = nullptr;
    BOOST_REQUIRE(EVP_PKEY_fromdata_init(ctx.get()) == 1);
    BOOST_REQUIRE(EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) == 1);
    return pkey_ptr(raw);
}

inline auto md_of(p11::hash_algorithm h) -> const EVP_MD* {
    switch (h) {
        case p11::hash_algorithm::sha1:
            return EVP_sha1();
        case p11::hash_algorithm::sha256:
            return EVP_sha256();
        case p11::hash_algorithm::sha384:
            return EVP_sha384();
        case p11::hash_algorithm::sha512:
            return EVP_sha512();
    }
    return EVP_sha256();
}

inline auto digest(p11::hash_algorithm h, std::string_view msg) -> p11::bytes {
    p11::bytes out(EVP_MAX_MD_SIZE);
    unsigned n = 0;
    BOOST_REQUIRE(EVP_Digest(msg.data(), msg.size(), out.data(), &n, md_of(h), nullptr) == 1);
    out.resize(n);
    return out;
}

inline auto verifies(const p11::public_key_info& k, p11::signature_scheme scheme,
                     p11::hash_algorithm h, std::span<const std::uint8_t> dgst,
                     std::span<const std::uint8_t> sig) -> bool {
    auto key = to_pkey(k);
    ctx_ptr ctx(EVP_PKEY_CTX_new(key.get(), nullptr));
    BOOST_REQUIRE(EVP_PKEY_verify_init(ctx.get()) == 1);
    BOOST_REQUIRE(EVP_PKEY_CTX_set_signature_md(ctx.get(), md_of(h)) == 1);
    p11::bytes der;
    if (scheme == p11::signature_scheme::ecdsa) {
        der = p11::ecdsa_der(sig);
        sig = der;
    } else if (scheme == p11::signature_scheme::rsa_pss) {
        BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PSS_PADDING) == 1);
        BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), md_of(h)) == 1);
        BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_pss_saltlen(
                          ctx.get(), static_cast<int>(p11::digest_length(h))) == 1);
    } else {
        BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) == 1);
    }
    return EVP_PKEY_verify(ctx.get(), sig.data(), sig.size(), dgst.data(), dgst.size()) == 1;
}

inline auto oaep_encrypt(const p11::public_key_info& k, p11::hash_algorithm h,
                         std::span<const std::uint8_t> plain) -> p11::bytes {
    auto key = to_pkey(k);
    ctx_ptr ctx(EVP_PKEY_CTX_new(key.get(), nullptr));
    BOOST_REQUIRE(EVP_PKEY_encrypt_init(ctx.get()) == 1);
    BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) == 1);
    BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), md_of(h)) == 1);
    BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), md_of(h)) == 1);
    std::size_t n = 0;
    BOOST_REQUIRE(EVP_PKEY_encrypt(ctx.get(), nullptr, &n, plain.data(), plain.size()) == 1);
    p11::bytes out(n);
    BOOST_REQUIRE(EVP_PKEY_encrypt(ctx.get(), out.data(), &n, plain.data(), plain.size()) == 1);
    out.resize(n);
    return out;
}

inline auto rv_of(const std::function<void()>& f) -> CK_RV {
    try {
        f();
    } catch (const p11::error& e) {
        return e.rv();
    }
    return CKR_OK;
}

// ── the scenario every backend runs ─────────────────────────────────────

using hashes = std::vector<p11::hash_algorithm>;
inline const hashes k_all_oaep{p11::hash_algorithm::sha1, p11::hash_algorithm::sha256,
                               p11::hash_algorithm::sha384, p11::hash_algorithm::sha512};

/// PEM text as OpenSSL objects, for checking signatures.
inline auto x509_of(const std::string& pem) -> std::unique_ptr<X509, decltype(&X509_free)> {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    return {PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free};
}
inline auto crl_of(const std::string& pem) -> std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)> {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    return {PEM_read_bio_X509_CRL(bio.get(), nullptr, nullptr, nullptr), &X509_CRL_free};
}

/// The cluster CA with its key on the token (raft/pkcs11_signing_key.hpp,
/// task 13b): a root made through the key, then certificates and a CRL
/// signed by it, each checked against the root; a key that is not the
/// root's is refused at once. On a `fips` token (see consumer_scenario) the
/// P-384 key cannot even sign the P-256 root's SHA-256 digest, so the
/// token refuses it before the certificate check can.
inline void ca_on_token(const p11::module& m, const p11::uri& base, const std::string& pin,
                        bool fips = false) {
    for (const std::string label : {"ec256", "ec384", "rsa2048"}) {
        BOOST_TEST_CONTEXT("CA key " << label) {
            auto key_uri = base;
            key_uri.object = label;
            key_uri.pin_value = pin;
            const p11::signing_key key(key_uri, [&m] { return m; });
            const auto root = rt::certificate_authority::make_external_root(
                rt::ca_options{.subject = {.common_name = "Token CA " + label}},
                p11::public_key_pem(key.public_key()), key.as_ca_key());
            auto ca = rt::certificate_authority::from_external(root, key.as_ca_key());
            BOOST_TEST(ca.root_certificate_pem() == root);
            const auto root_x509 = x509_of(root);
            BOOST_REQUIRE(root_x509);
            EVP_PKEY* root_key = X509_get0_pubkey(root_x509.get());
            BOOST_TEST(X509_verify(root_x509.get(), root_key) == 1);

            rt::leaf_certificate_options lo;
            lo.dns_names = {"node1.example"};
            const auto csr = rt::generate_key_and_csr(lo);
            rt::csr_signing_options so;
            so.dns_names = {"node1.example"};
            so.server_auth = true;
            const auto signed_leaf = ca.sign_csr(csr.csr_pem, so);
            BOOST_TEST(X509_verify(x509_of(signed_leaf.certificate_pem).get(), root_key) == 1);

            rt::leaf_certificate_options io;
            io.dns_names = {"node2.example"};
            const auto issued = ca.issue(io);
            BOOST_TEST(X509_verify(x509_of(issued.certificate_pem).get(), root_key) == 1);
            ca.revoke(issued);
            const auto crl = crl_of(ca.crl_pem());
            BOOST_REQUIRE(crl);
            BOOST_TEST(X509_CRL_verify(crl.get(), root_key) == 1);
            BOOST_TEST(sk_X509_REVOKED_num(X509_CRL_get_REVOKED(crl.get())) == 1);
            BOOST_CHECK_THROW((void)ca.export_root_material(), std::logic_error);

            auto other_uri = key_uri;
            other_uri.object = label == "ec256" ? "ec384" : "ec256";
            const p11::signing_key other(other_uri, [&m] { return m; });
            const auto adopt = [&] {
                (void)rt::certificate_authority::from_external(root, other.as_ca_key());
            };
            if (fips && label == "ec256") {
                bool refused = false;
                try {
                    adopt();
                } catch (const p11::error&) {
                    refused = true;
                } catch (const std::invalid_argument&) {
                    refused = true;
                }
                BOOST_TEST(refused);
            } else {
                BOOST_CHECK_THROW(adopt(), std::invalid_argument);
            }
        }
    }
    // A decryption key does not sign.
    auto dec = base;
    dec.object = "rsa-dec";
    dec.pin_value = pin;
    const p11::signing_key not_signing(dec, [&m] { return m; });
    const auto d = digest(p11::hash_algorithm::sha256, "x");
    BOOST_TEST(rv_of([&] { (void)not_signing.sign_digest(d); }) != CKR_OK);
}

/// OIDC signing keys made on the token (task 13c): a JWS signed through
/// `signing_key` verifies with the token key's public half, for RS256 and
/// ES256.
inline void jws_on_token(const p11::module& m, const p11::uri& base, const std::string& pin) {
    auto token = base;
    token.pin_value = pin;
    for (const auto alg : {kythira::jose::jws_alg::rs256, kythira::jose::jws_alg::es256}) {
        const bool ec = alg == kythira::jose::jws_alg::es256;
        BOOST_TEST_CONTEXT((ec ? "ES256" : "RS256")) {
            const auto key = p11::signing_key::generate(
                token, ec ? p11::key_spec::ec_p256 : p11::key_spec::rsa_2048,
                ec ? "oidc-es256" : "oidc-rs256", [&m] { return m; });
            const kythira::jose::digest_signer signer = [&key](std::span<const unsigned char> d) {
                return key.sign_digest(d);
            };
            const auto jws = kythira::jose::sign_compact(boost::json::object{{"typ", "JWT"}},
                                                         R"({"sub":"x"})", signer, alg);
            const auto pub = to_pkey(key.public_key());
            const auto verified = kythira::jose::verify_compact(jws, pub.get(), alg);
            BOOST_REQUIRE(verified.has_value());
            BOOST_TEST(verified->payload == R"({"sub":"x"})");
        }
    }
}

/// Security strength in bits (NIST SP 800-57 part 1, table 2) of a key a
/// consumer signs with.
inline auto strength_bits(p11::key_spec spec) -> unsigned {
    switch (spec) {
        case p11::key_spec::ec_p384:
            return 192;
        case p11::key_spec::rsa_2048:
            return 112;
        default:
            return 128;
    }
}

/// Collision-resistance strength in bits of a signature's digest (SP
/// 800-57 part 1, table 3).
inline auto strength_bits(p11::hash_algorithm h) -> unsigned {
    switch (h) {
        case p11::hash_algorithm::sha1:
            return 80;
        case p11::hash_algorithm::sha384:
            return 192;
        case p11::hash_algorithm::sha512:
            return 256;
        default:
            return 128;
    }
}

/// `token_uri` names a token whose user PIN is `pin`; `oaep` are the
/// hashes its RSA-OAEP takes. A `fips` token (AWS CloudHSM in FIPS mode)
/// refuses to sign a digest weaker than the key, such as SHA-256 with a
/// P-384 key; on it the scenario expects that refusal instead of a
/// signature, and every other pairing must still sign and verify.
inline void consumer_scenario(const p11::module& m, const std::string& token_uri,
                              const std::string& pin, std::string_view tag,
                              const hashes& oaep = k_all_oaep, bool fips = false) {
    BOOST_TEST_CONTEXT(tag) {
        const auto base = p11::uri::parse(token_uri);
        auto s = m.open(base, pin);

        struct pair_case {
            p11::key_spec spec;
            p11::key_usage usage;
            std::string label;
            std::uint8_t id;
        };
        const std::array<pair_case, 6> cases{{
            {p11::key_spec::ec_p256, p11::key_usage::sign, "ec256", 0x11},
            {p11::key_spec::ec_p384, p11::key_usage::sign, "ec384", 0x12},
            {p11::key_spec::rsa_2048, p11::key_usage::sign, "rsa2048", 0x21},
            {p11::key_spec::rsa_3072, p11::key_usage::sign, "rsa3072", 0x22},
            {p11::key_spec::rsa_2048, p11::key_usage::decrypt, "rsa-dec", 0x31},
            {p11::key_spec::rsa_4096, p11::key_usage::decrypt, "rsa4096-dec", 0x32},
        }};
        for (const auto& c : cases) {
            BOOST_TEST_CONTEXT(c.label) {
                const std::array<std::uint8_t, 2> id{0x4b, c.id};
                (void)s.generate_key_pair(c.spec, c.usage, c.label, id);

                // Found by label, by id, and by both, as a private key.
                auto by_label = base;
                by_label.object = c.label;
                auto by_id = base;
                by_id.id = p11::bytes(id.begin(), id.end());
                by_id.type = p11::object_type::private_key;
                auto both = by_label;
                both.id = by_id.id;
                const auto key = s.find(by_label);
                BOOST_TEST(s.find(by_id) == key);
                BOOST_TEST(s.find(both) == key);
                auto public_uri = by_label;
                public_uri.type = p11::object_type::public_key;
                const auto pub_obj = s.find(public_uri);
                BOOST_TEST(pub_obj != key);

                const auto pub = s.public_key(key);
                const bool ec =
                    c.spec == p11::key_spec::ec_p256 || c.spec == p11::key_spec::ec_p384;
                BOOST_TEST(pub.key_type == (ec ? CKK_EC : CKK_RSA));
                BOOST_TEST(s.public_key(pub_obj).key_type == pub.key_type);

                if (c.usage == p11::key_usage::sign) {
                    const std::vector<p11::signature_scheme> schemes =
                        ec ? std::vector{p11::signature_scheme::ecdsa}
                           : std::vector{p11::signature_scheme::rsa_pkcs1,
                                         p11::signature_scheme::rsa_pss};
                    for (const auto scheme : schemes) {
                        for (const auto h :
                             {p11::hash_algorithm::sha256, p11::hash_algorithm::sha384,
                              p11::hash_algorithm::sha512}) {
                            const auto d = digest(h, "message for " + c.label);
                            if (fips && strength_bits(h) < strength_bits(c.spec)) {
                                BOOST_TEST_INFO("digest weaker than the key");
                                const auto weak = [&] { (void)s.sign_digest(key, scheme, h, d); };
                                BOOST_TEST(rv_of(weak) != CKR_OK);
                                continue;
                            }
                            const auto sig = s.sign_digest(key, scheme, h, d);
                            BOOST_TEST(verifies(pub, scheme, h, d, sig));
                            auto other = digest(h, "another message");
                            BOOST_TEST(!verifies(pub, scheme, h, other, sig));
                        }
                    }
                    // A digest of the wrong length never reaches the token.
                    const auto short_digest = digest(p11::hash_algorithm::sha256, "x");
                    BOOST_TEST(rv_of([&] {
                                   (void)s.sign_digest(key, schemes.front(),
                                                       p11::hash_algorithm::sha384, short_digest);
                               }) == CKR_DATA_LEN_RANGE);
                    // SHA-1 never signs.
                    const auto sha1 = digest(p11::hash_algorithm::sha1, "x");
                    BOOST_TEST(rv_of([&] {
                                   (void)s.sign_digest(key, schemes.front(),
                                                       p11::hash_algorithm::sha1, sha1);
                               }) == CKR_MECHANISM_INVALID);
                    if (!ec) {
                        // Not a decryption key.
                        const std::array<std::uint8_t, 4> plain{1, 2, 3, 4};
                        const auto ct = oaep_encrypt(pub, oaep.front(), plain);
                        BOOST_TEST(rv_of([&] { (void)s.decrypt_oaep(key, oaep.front(), ct); }) !=
                                   CKR_OK);
                    }
                } else {
                    for (const auto h : oaep) {
                        std::array<std::uint8_t, 32> data_key{};
                        BOOST_REQUIRE(RAND_bytes(data_key.data(), data_key.size()) == 1);
                        const auto ct = oaep_encrypt(pub, h, data_key);
                        const auto back = s.decrypt_oaep(key, h, ct);
                        BOOST_TEST(back == p11::bytes(data_key.begin(), data_key.end()),
                                   boost::test_tools::per_element());
                    }
                    // Envelope encryption (pkcs11_envelope.hpp) with this key: a
                    // data key sealed in software opens on the token, and only
                    // for the binding it was sealed for.
                    const auto env_hash =
                        oaep.size() == 1 ? oaep.front() : p11::hash_algorithm::sha256;
                    const p11::envelope_key env(s, key, env_hash);
                    std::array<std::uint8_t, 32> data_key{};
                    BOOST_REQUIRE(RAND_bytes(data_key.data(), data_key.size()) == 1);
                    const std::string ctx = "stream=orders";
                    const std::string other_ctx = "stream=billing";
                    const auto as_bytes = [](const std::string& t) {
                        return std::span(reinterpret_cast<const std::uint8_t*>(t.data()), t.size());
                    };
                    auto sealed = env.seal(data_key, as_bytes(ctx));
                    BOOST_TEST(env.open(sealed, as_bytes(ctx)) ==
                                   p11::bytes(data_key.begin(), data_key.end()),
                               boost::test_tools::per_element());
                    BOOST_TEST(rv_of([&] { (void)env.open(sealed, as_bytes(other_ctx)); }) ==
                               CKR_ENCRYPTED_DATA_INVALID);
                    auto tampered = sealed;
                    tampered.back() ^= 0x01U;
                    // Refused by the token's OAEP check (SoftHSM2 answers
                    // CKR_GENERAL_ERROR rather than CKR_ENCRYPTED_DATA_INVALID).
                    BOOST_TEST(rv_of([&] { (void)env.open(tampered, as_bytes(ctx)); }) != CKR_OK);
                    BOOST_TEST(rv_of([&] {
                                   (void)env.open(std::span(sealed).first(3), as_bytes(ctx));
                               }) == CKR_ENCRYPTED_DATA_INVALID);
                    BOOST_TEST(rv_of([&] {
                                   const std::vector<std::uint8_t> big(env.max_secret() + 1, 7);
                                   (void)env.seal(big, as_bytes(ctx));
                               }) == CKR_DATA_LEN_RANGE);
                    if (c.label == "rsa4096-dec") {
                        // Sealed for the other decryption key: refused here.
                        auto other_key = base;
                        other_key.object = "rsa-dec";
                        const p11::envelope_key other(s, s.find(other_key), env_hash);
                        BOOST_TEST(rv_of([&] {
                                       (void)env.open(other.seal(data_key, as_bytes(ctx)),
                                                      as_bytes(ctx));
                                   }) != CKR_OK);
                    }

                    // Not a signing key.
                    const auto d = digest(p11::hash_algorithm::sha256, "m");
                    BOOST_TEST(rv_of([&] {
                                   (void)s.sign_digest(key, p11::signature_scheme::rsa_pkcs1,
                                                       p11::hash_algorithm::sha256, d);
                               }) != CKR_OK);
                }
            }
        }

        // The keys are sensitive: no private value leaves the token.
        auto rsa = base;
        rsa.object = "rsa2048";
        const std::array<CK_ATTRIBUTE_TYPE, 2> secret{CKA_PRIVATE_EXPONENT, CKA_PRIME_1};
        const auto values =
            s.unrestricted().b.get_attributes(s.unrestricted().handle, s.find(rsa), secret);
        BOOST_TEST(!values[0].has_value());
        BOOST_TEST(!values[1].has_value());

        // EC keys in the subset only sign.
        const std::array<std::uint8_t, 2> id{0x4b, 0x99};
        BOOST_TEST(rv_of([&] {
                       (void)s.generate_key_pair(p11::key_spec::ec_p256, p11::key_usage::decrypt,
                                                 "ec-dec", id);
                   }) == CKR_KEY_FUNCTION_NOT_PERMITTED);

        // Two keys under one label: the URI is ambiguous, and saying which
        // by id settles it.
        const std::array<std::uint8_t, 2> id_a{0x4b, 0x41};
        const std::array<std::uint8_t, 2> id_b{0x4b, 0x42};
        (void)s.generate_key_pair(p11::key_spec::ec_p256, p11::key_usage::sign, "twice", id_a);
        (void)s.generate_key_pair(p11::key_spec::ec_p256, p11::key_usage::sign, "twice", id_b);
        auto twice = base;
        twice.object = "twice";
        BOOST_TEST(rv_of([&] { (void)s.find(twice); }) == CKR_TEMPLATE_INCONSISTENT);
        twice.id = p11::bytes(id_b.begin(), id_b.end());
        BOOST_TEST(rv_of([&] { (void)s.find(twice); }) == CKR_OK);

        // No such object; a URI naming no object at all.
        auto missing = base;
        missing.object = "no-such-key";
        BOOST_TEST(rv_of([&] { (void)s.find(missing); }) == CKR_OBJECT_HANDLE_INVALID);
        BOOST_TEST(rv_of([&] { (void)s.find(base); }) == CKR_ARGUMENTS_BAD);

        // A second session of the same application is logged in already.
        auto again = m.open(base, pin);
        auto ec_uri = base;
        ec_uri.object = "ec256";
        const auto d = digest(p11::hash_algorithm::sha256, "second session");
        const auto key = again.find(ec_uri);
        BOOST_TEST(verifies(
            again.public_key(key), p11::signature_scheme::ecdsa, p11::hash_algorithm::sha256, d,
            again.sign_digest(key, p11::signature_scheme::ecdsa, p11::hash_algorithm::sha256, d)));

        ca_on_token(m, base, pin, fips);
        jws_on_token(m, base, pin);

        // No token by that name; a library that is not this one.
        BOOST_TEST(rv_of([&] { (void)m.open(p11::uri::parse("pkcs11:token=nobody"), pin); }) ==
                   CKR_TOKEN_NOT_PRESENT);
        auto other_lib = base;
        other_lib.library_manufacturer = "Somebody Else";
        BOOST_TEST(rv_of([&] { (void)m.open(other_lib, pin); }) == CKR_TOKEN_NOT_PRESENT);
    }
}

/// A URI naming the token by every attribute the module reports for it,
/// so the lookup is checked against the real CK_*_INFO strings.
inline auto full_token_uri(const p11::module& m, const std::string& label) -> std::string {
    const auto tokens = m.matching_tokens(p11::uri::parse("pkcs11:token=" + label));
    BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
    const auto lib = m.library();
    p11::uri u;
    u.library_manufacturer = lib.manufacturer;
    u.library_description = lib.description;
    u.library_version = p11::version_number{lib.version.major, lib.version.minor};
    u.slot_id = tokens[0].slot;
    u.slot_description = tokens[0].slot_description;
    u.slot_manufacturer = tokens[0].slot_manufacturer;
    u.token = tokens[0].label;
    u.manufacturer = tokens[0].manufacturer;
    u.model = tokens[0].model;
    u.serial = tokens[0].serial;
    // And the text form reads back the same.
    BOOST_TEST((p11::uri::parse(u.to_string()) == u));
    return u.to_string();
}

}  // namespace kythira::hsm::test
