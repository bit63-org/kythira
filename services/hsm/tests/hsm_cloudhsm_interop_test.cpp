// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Interoperability with AWS CloudHSM (.kiro/specs/hsm-independent-layers/
// task 8, Requirement 10.5), as far as AWS allows. Kythira's consumers
// (the CA, Kinesis, IAM's OIDC issuer, the KMS) reach a token only through
// core's kythira::pkcs11::module, so moving them between the virtual HSM
// and CloudHSM must be a configuration change and nothing else:
//
//   * the consumer scenario (hsm_test_consumers.hpp) runs against the
//     split virtual HSM (three store-only hsm_node members, a crypto-only
//     node and an endpoint, through libkythira_pkcs11.so on the endpoint)
//     and against CloudHSM's PKCS#11 library, through one function whose
//     only inputs are a module path, a token label and a PIN;
//   * a key pair made on either side signs there, and its public key,
//     exported and imported into the other side, verifies the signature
//     there too (EC P-256 with ECDSA, RSA-2048 with PKCS #1 v1.5).
//
// It needs a CloudHSM cluster the host can reach, with Client SDK 5's
// PKCS#11 library configured for it and a crypto user, so it runs only
// from the dispatch-only real-cloud bundle (scripts/hsm-cloudhsm/,
// .github/workflows/hsm-cloudhsm-interop.yml) on an instance in the
// cluster's VPC:
//
//   KYTHIRA_HSM_CLOUDHSM_MODULE    CloudHSM's library
//                                  (/opt/cloudhsm/lib/libcloudhsm_pkcs11.so)
//   KYTHIRA_HSM_CLOUDHSM_TOKEN     its token label (hsm1)
//   KYTHIRA_HSM_CLOUDHSM_PIN_FILE  a file holding the crypto user's
//                                  "user:password"
//   KYTHIRA_HSM_CLOUDHSM_OAEP      the RSA-OAEP hashes to exercise
//                                  (default sha1,sha256,sha384,sha512)
//   KYTHIRA_HSM_CLOUDHSM_FIPS      0 for a NON_FIPS cluster; otherwise the
//                                  token is expected to refuse a signature
//                                  digest weaker than the key (FIPS mode)
//
// Without them every case that needs CloudHSM is skipped and says so;
// the virtual HSM's case still runs. Not registered in CTest.

#define BOOST_TEST_MODULE hsm_cloudhsm_interop_test
#include "hsm_process_cluster.hpp"
#include "hsm_test_consumers.hpp"

#include <boost/test/unit_test.hpp>
#include <openssl/evp.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#ifndef KYTHIRA_PKCS11_LIBRARY
#define KYTHIRA_PKCS11_LIBRARY "libkythira_pkcs11.so"
#endif

namespace hsm = kythira::hsm;
namespace p11 = kythira::pkcs11;
namespace t = kythira::hsm::test;

namespace {

/// What it takes to reach one PKCS#11 token: the whole configuration
/// difference between the two sides.
struct token_config {
    std::string module_path;
    std::string label;
    std::string pin;
    t::hashes oaep = t::k_all_oaep;
    bool fips = false;
};

auto env(const char* name) -> std::optional<std::string> {
    const char* v = std::getenv(name);  // NOLINT(concurrency-mt-unsafe)
    if (v == nullptr || *v == 0) {
        return std::nullopt;
    }
    return std::string(v);
}

auto parse_hashes(std::string_view text) -> t::hashes {
    t::hashes out;
    std::stringstream ss{std::string(text)};
    std::string h;
    while (std::getline(ss, h, ',')) {
        if (h == "sha1") {
            out.push_back(p11::hash_algorithm::sha1);
        } else if (h == "sha256") {
            out.push_back(p11::hash_algorithm::sha256);
        } else if (h == "sha384") {
            out.push_back(p11::hash_algorithm::sha384);
        } else if (h == "sha512") {
            out.push_back(p11::hash_algorithm::sha512);
        } else {
            BOOST_FAIL("KYTHIRA_HSM_CLOUDHSM_OAEP: unknown hash " << h);
        }
    }
    return out;
}

/// CloudHSM's token from the environment, when the bundle set it up.
auto cloudhsm() -> std::optional<token_config> {
    const auto module = env("KYTHIRA_HSM_CLOUDHSM_MODULE");
    const auto pin_file = env("KYTHIRA_HSM_CLOUDHSM_PIN_FILE");
    if (!module || !pin_file) {
        return std::nullopt;
    }
    token_config c;
    c.module_path = *module;
    c.label = env("KYTHIRA_HSM_CLOUDHSM_TOKEN").value_or("hsm1");
    std::ifstream in(*pin_file);
    std::getline(in, c.pin);
    BOOST_REQUIRE_MESSAGE(!c.pin.empty(), "no PIN in " << *pin_file);
    if (const auto oaep = env("KYTHIRA_HSM_CLOUDHSM_OAEP")) {
        c.oaep = parse_hashes(*oaep);
    }
    c.fips = env("KYTHIRA_HSM_CLOUDHSM_FIPS").value_or("1") != "0";
    return c;
}

auto load(const token_config& c) -> p11::module {
    return p11::module::load(
        p11::uri::parse("pkcs11:token=" + c.label + "?module-path=" + c.module_path));
}

/// The consumers' scenario on `c`'s token. Nothing in here knows which
/// side it is on.
void consumers_on(const token_config& c, std::string_view tag) {
    const auto m = load(c);
    BOOST_TEST_MESSAGE(tag << ": " << m.library().manufacturer << " / " << m.library().description);
    t::consumer_scenario(m, t::full_token_uri(m, c.label), c.pin, tag, c.oaep, c.fips);
}

/// The split virtual HSM, reached through its endpoint by
/// libkythira_pkcs11.so with a configuration file in the cluster's
/// directory.
struct split_virtual_hsm : t::process_cluster {
    std::size_t crypto_node;
    std::size_t relay = 0;

    split_virtual_hsm()
        : process_cluster({"store", "store", "store"}, 0, false), crypto_node(start_crypto()) {
        BOOST_REQUIRE(t::eventually([&] { return ready(crypto_node); }, std::chrono::seconds{60}));
        initialize(std::chrono::seconds{120}, crypto_node);
        relay = start_endpoint({crypto_node});
        BOOST_REQUIRE(t::eventually([&] { return ready(relay); }, std::chrono::seconds{60}));
        const auto conf = (dir() / "pkcs11.conf").string();
        std::ofstream(conf) << "endpoint = 127.0.0.1:" << client_at(relay).port << "\n"
                            << "cert = " << app_files().cert << "\n"
                            << "key = " << app_files().key << "\n"
                            << "ca = " << ca_path() << "\n"
                            << "timeout_s = 30\n";
        ::setenv("KYTHIRA_PKCS11_CONF", conf.c_str(), 1);  // NOLINT(concurrency-mt-unsafe)
    }

    [[nodiscard]] static auto token() -> token_config {
        // $KYTHIRA_PKCS11_LIBRARY_PATH when the test runs away from its
        // build tree, as the CloudHSM bundle does on its instance.
        return {env("KYTHIRA_PKCS11_LIBRARY_PATH").value_or(KYTHIRA_PKCS11_LIBRARY), "alpha",
                t::k_cluster_user_pin, t::k_all_oaep};
    }
};

// -- Cross-verification ------------------------------------------------------

/// A DER OCTET STRING around `point`, as CKA_EC_POINT carries it.
auto der_octet_string(const p11::bytes& point) -> p11::bytes {
    BOOST_REQUIRE(point.size() < 128U);
    p11::bytes out{0x04, static_cast<std::uint8_t>(point.size())};
    out.insert(out.end(), point.begin(), point.end());
    return out;
}

/// `pub` imported into `s`'s token as a session public key that verifies.
auto import_public(p11::session& s, const p11::public_key_info& pub) -> CK_OBJECT_HANDLE {
    std::vector<p11::attribute> tmpl{p11::attribute::of_ulong(CKA_CLASS, CKO_PUBLIC_KEY),
                                     p11::attribute::of_ulong(CKA_KEY_TYPE, pub.key_type),
                                     p11::attribute::of_bool(CKA_TOKEN, false),
                                     p11::attribute::of_bool(CKA_VERIFY, true),
                                     p11::attribute::of_string(CKA_LABEL, "interop-import")};
    if (pub.key_type == CKK_EC) {
        tmpl.push_back(p11::attribute::of_bytes(CKA_EC_PARAMS, pub.ec_params));
        tmpl.push_back(p11::attribute::of_bytes(CKA_EC_POINT, der_octet_string(pub.ec_point)));
    } else {
        tmpl.push_back(p11::attribute::of_bytes(CKA_MODULUS, pub.modulus));
        tmpl.push_back(p11::attribute::of_bytes(CKA_PUBLIC_EXPONENT, pub.public_exponent));
    }
    auto raw = s.unrestricted();
    return raw.b.create_object(raw.handle, tmpl);
}

/// A pair of `spec` made on `from`, a signature made there, verified on
/// `to` with the public key exported from `from`.
void cross_verify(const token_config& from, const token_config& to, p11::key_spec spec,
                  std::string_view tag) {
    BOOST_TEST_CONTEXT(tag) {
        const auto mf = load(from);
        const auto mt = load(to);
        auto sf = mf.open(p11::uri::parse(t::full_token_uri(mf, from.label)), from.pin);
        auto st = mt.open(p11::uri::parse(t::full_token_uri(mt, to.label)), to.pin);
        const bool ec = spec == p11::key_spec::ec_p256;
        const std::vector<std::uint8_t> id{0x1e, static_cast<std::uint8_t>(ec ? 1 : 2)};
        const auto [pub_h, priv_h] =
            sf.generate_key_pair(spec, p11::key_usage::sign, "interop-" + std::string(tag), id);
        const auto pub = sf.public_key(pub_h);

        // SHA-256 of the message, signed as a digest on `from`.
        const std::string message = "signed on one HSM, verified on the other";
        p11::bytes digest(32);
        unsigned len = 0;
        BOOST_REQUIRE(EVP_Digest(message.data(), message.size(), digest.data(), &len, EVP_sha256(),
                                 nullptr) == 1);
        const auto scheme = ec ? p11::signature_scheme::ecdsa : p11::signature_scheme::rsa_pkcs1;
        const auto sig = sf.sign_digest(priv_h, scheme, p11::hash_algorithm::sha256, digest);

        const auto imported = import_public(st, pub);
        auto raw = st.unrestricted();
        if (ec) {
            const CK_MECHANISM m{CKM_ECDSA, nullptr, 0};
            BOOST_TEST(raw.b.verify(raw.handle, m, imported, digest, sig),
                       "the ECDSA signature verifies on the other side");
            auto tampered = sig;
            tampered.back() ^= 1U;
            BOOST_TEST(!raw.b.verify(raw.handle, m, imported, digest, tampered),
                       "a changed signature does not");
        } else {
            CK_MECHANISM m{CKM_SHA256_RSA_PKCS, nullptr, 0};
            const std::vector<std::uint8_t> msg(message.begin(), message.end());
            BOOST_TEST(raw.b.verify(raw.handle, m, imported, msg, sig),
                       "the RSA signature verifies on the other side");
        }
    }
}

auto cloudhsm_available() -> boost::test_tools::assertion_result {
    boost::test_tools::assertion_result r(env("KYTHIRA_HSM_CLOUDHSM_MODULE").has_value() &&
                                          env("KYTHIRA_HSM_CLOUDHSM_PIN_FILE").has_value());
    r.message() << "KYTHIRA_HSM_CLOUDHSM_MODULE and _PIN_FILE are unset: no CloudHSM here";
    return r;
}

}  // namespace

BOOST_FIXTURE_TEST_CASE(consumers_on_the_split_virtual_hsm, split_virtual_hsm) {
    consumers_on(token(), "the split virtual HSM");
}

/// Which attributes CloudHSM answers for each half of an EC and an RSA
/// pair, one C_GetAttributeValue per attribute, logged rather than
/// checked: CloudHSM refuses some reads PKCS#11 permits, and a run costs
/// an HSM-hour, so one run should show the whole map, not just the first
/// refusal.
BOOST_AUTO_TEST_CASE(cloudhsm_attribute_map,
                     *boost::unit_test::precondition([](auto) { return cloudhsm_available(); })) {
    const auto c = *cloudhsm();
    const auto m = load(c);
    const auto lib = m.library();
    BOOST_TEST_MESSAGE("CloudHSM PKCS#11 library " << lib.description << " "
                                                   << int{lib.version.major} << "."
                                                   << int{lib.version.minor});
    auto s = m.open(p11::uri::parse(t::full_token_uri(m, c.label)), c.pin);
    auto raw = s.unrestricted();
    struct probe {
        CK_ATTRIBUTE_TYPE type;
        const char* name;
    };
    static constexpr std::array<probe, 8> probes{{
        {CKA_CLASS, "CKA_CLASS"},
        {CKA_KEY_TYPE, "CKA_KEY_TYPE"},
        {CKA_ID, "CKA_ID"},
        {CKA_LABEL, "CKA_LABEL"},
        {CKA_MODULUS, "CKA_MODULUS"},
        {CKA_PUBLIC_EXPONENT, "CKA_PUBLIC_EXPONENT"},
        {CKA_EC_PARAMS, "CKA_EC_PARAMS"},
        {CKA_EC_POINT, "CKA_EC_POINT"},
    }};
    const auto map = [&](CK_OBJECT_HANDLE h, std::string_view what) {
        for (const auto& p : probes) {
            const std::array<CK_ATTRIBUTE_TYPE, 1> one{p.type};
            try {
                const auto v = raw.b.get_attributes(raw.handle, h, one);
                BOOST_TEST_MESSAGE("  " << what << " " << p.name << ": "
                                        << (v[0] ? std::to_string(v[0]->size()) + " bytes"
                                                 : std::string("absent")));
            } catch (const p11::error& e) {
                BOOST_TEST_MESSAGE("  " << what << " " << p.name << ": " << e.what());
            }
        }
    };
    const std::array<std::uint8_t, 2> ec_id{0x5a, 0x01};
    const std::array<std::uint8_t, 2> rsa_id{0x5a, 0x02};
    const auto [ec_pub, ec_priv] =
        s.generate_key_pair(p11::key_spec::ec_p256, p11::key_usage::sign, "probe-ec", ec_id);
    const auto [rsa_pub, rsa_priv] =
        s.generate_key_pair(p11::key_spec::rsa_2048, p11::key_usage::sign, "probe-rsa", rsa_id);
    map(ec_pub, "EC P-256 public");
    map(ec_priv, "EC P-256 private");
    map(rsa_pub, "RSA-2048 public");
    map(rsa_priv, "RSA-2048 private");
    for (const auto h : {ec_pub, ec_priv, rsa_pub, rsa_priv}) {
        raw.b.destroy_object(raw.handle, h);
    }
    BOOST_TEST(true);
}

BOOST_AUTO_TEST_CASE(consumers_on_cloudhsm,
                     *boost::unit_test::precondition([](auto) { return cloudhsm_available(); })) {
    consumers_on(*cloudhsm(), "AWS CloudHSM");
}

BOOST_FIXTURE_TEST_CASE(keys_made_on_either_side_verify_on_the_other, split_virtual_hsm,
                        *boost::unit_test::precondition([](auto) {
                            return cloudhsm_available();
                        })) {
    const auto aws = *cloudhsm();
    const auto kythira = token();
    cross_verify(kythira, aws, p11::key_spec::ec_p256, "EC P-256 from Kythira to CloudHSM");
    cross_verify(aws, kythira, p11::key_spec::ec_p256, "EC P-256 from CloudHSM to Kythira");
    cross_verify(kythira, aws, p11::key_spec::rsa_2048, "RSA-2048 from Kythira to CloudHSM");
    cross_verify(aws, kythira, p11::key_spec::rsa_2048, "RSA-2048 from CloudHSM to Kythira");
}
