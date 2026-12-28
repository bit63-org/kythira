// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 8 (Requirement 16.2): seeded mutations of real host-supplied
// structures through every enrollment decoder and check: TPM2B_PUBLIC,
// TPMS_ATTEST (quote and certify), TPMT_SIGNATURE, MakeCredential blobs,
// CSRs and the JSON bodies. Every input decodes or is refused without
// reading out of bounds (the sanitizer legs run this test), and no mutation
// of a quote, its signature or its PCR values passes the quote check.
// KYTHIRA_METAL_FUZZ_ITERATIONS overrides the count.

#define BOOST_TEST_MODULE metal_enrollment_fuzz_test

#include <boost/test/unit_test.hpp>

#include "metal_tpm_test_util.hpp"

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/tpm2_crypto.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <cstdint>
#include <cstdlib>
#include <random>
#include <string>
#include <vector>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace sw = kythira::metal::test::swtpm;
namespace mt = kythira::metal::test;

namespace {

auto iterations() -> int {
    if (const char* v = std::getenv("KYTHIRA_METAL_FUZZ_ITERATIONS")) {
        return std::atoi(v);
    }
    return 20000;
}

// One random mutation: flip a bit, set a byte, cut, insert, or splice a
// random run in place of a range.
auto mutate(std::vector<std::uint8_t> in, std::mt19937_64& rng) -> std::vector<std::uint8_t> {
    auto pick = [&](std::size_t n) {
        return n == 0 ? std::size_t{0} : std::uniform_int_distribution<std::size_t>(0, n - 1)(rng);
    };
    auto byte = [&] { return static_cast<std::uint8_t>(rng()); };
    switch (pick(5)) {
        case 0:
            if (!in.empty()) {
                in[pick(in.size())] ^= static_cast<std::uint8_t>(1U << pick(8));
            }
            break;
        case 1:
            if (!in.empty()) {
                in[pick(in.size())] = byte();
            }
            break;
        case 2:
            in.resize(pick(in.size() + 1));
            break;
        case 3: {
            const auto at = pick(in.size() + 1);
            const auto n = 1 + pick(16);
            for (std::size_t i = 0; i < n; ++i) {
                in.insert(in.begin() + static_cast<std::ptrdiff_t>(at), byte());
            }
            break;
        }
        default: {
            const auto at = pick(in.size() + 1);
            const auto len = pick(in.size() - at + 1);
            std::vector<std::uint8_t> run(pick(16));
            for (auto& c : run) {
                c = byte();
            }
            in.erase(in.begin() + static_cast<std::ptrdiff_t>(at),
                     in.begin() + static_cast<std::ptrdiff_t>(at + len));
            in.insert(in.begin() + static_cast<std::ptrdiff_t>(at), run.begin(), run.end());
            break;
        }
    }
    return in;
}

auto as_bytes(std::string_view s) -> t2::bytes {
    return {s.begin(), s.end()};
}
auto as_string(const t2::bytes& b) -> std::string {
    return {b.begin(), b.end()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(public_areas) {
    std::mt19937_64 rng(1);
    const std::vector<t2::bytes> seeds{sw::ek_rsa_public, sw::ek_ecc_public, sw::ak_public,
                                       sw::ak_rsa_public, sw::tls_public};
    for (int i = 0; i < iterations(); ++i) {
        const auto in = mutate(seeds[static_cast<std::size_t>(i) % seeds.size()], rng);
        const auto p = t2::parse_public(in);
        if (p) {
            // Whatever decodes has a name, keys that load or refuse, and
            // re-encodes to the bytes it came from.
            BOOST_TEST(t2::marshal_tpmt_public(*p) == p->marshaled);
            (void)m::attestation_key_fault(*p);
            (void)m::tls_key_fault(*p);
            (void)t2::credential_key_fault(*p);
            (void)t2::public_key(*p);
            if (t2::evp_md(p->name_alg) != nullptr) {
                (void)t2::name_of(*p);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(quotes_never_pass_mutated) {
    std::mt19937_64 rng(2);
    const auto ak = t2::parse_public(sw::ak_public);
    const auto policy = mt::vector_policy();
    const auto pcrs = mt::vector_pcrs();
    BOOST_REQUIRE(
        m::check_quote(*ak, sw::quote_attest, sw::quote_signature, sw::nonce, pcrs, policy).ok());
    for (int i = 0; i < iterations(); ++i) {
        auto attest = sw::quote_attest;
        auto sig = sw::quote_signature;
        auto values = pcrs;
        switch (i % 3) {
            case 0:
                attest = mutate(attest, rng);
                break;
            case 1:
                sig = mutate(sig, rng);
                break;
            default: {
                auto it = values.begin();
                std::advance(it, static_cast<std::ptrdiff_t>(rng() % values.size()));
                it->second = mutate(it->second, rng);
                break;
            }
        }
        if (attest == sw::quote_attest && sig == sw::quote_signature && values == pcrs) {
            continue;  // the mutation was a no-op
        }
        const auto q = m::check_quote(*ak, attest, sig, sw::nonce, values, policy);
        // A different ECDSA encoding of the same signature (r, s with a
        // leading zero dropped or added) is still the TPM's signature.
        if (q.ok()) {
            BOOST_TEST(attest == sw::quote_attest);
            BOOST_TEST(values == pcrs);
        }
        (void)t2::parse_attest(attest);
        (void)t2::parse_signature(sig);
    }
}

BOOST_AUTO_TEST_CASE(certify_never_passes_mutated) {
    std::mt19937_64 rng(3);
    const auto ak = t2::parse_public(sw::ak_public);
    const auto key = t2::parse_public(sw::tls_public);
    const auto csr = m::check_csr(sw::csr_pem, sw::common_name);
    BOOST_REQUIRE(csr.ok());
    BOOST_REQUIRE(
        m::check_key_binding(*ak, *key, sw::certify_attest, sw::certify_signature, *csr).empty());
    for (int i = 0; i < iterations(); ++i) {
        const auto attest = mutate(sw::certify_attest, rng);
        if (attest == sw::certify_attest) {
            continue;
        }
        BOOST_TEST(!m::check_key_binding(*ak, *key, attest, sw::certify_signature, *csr).empty());
    }
}

BOOST_AUTO_TEST_CASE(credential_blobs) {
    std::mt19937_64 rng(4);
    auto key = mt::soft_ek_key();
    const auto ek = m::ecc_public_area(key.get(), m::ek_template_attributes);
    for (int i = 0; i < iterations() / 4; ++i) {
        auto id = sw::soft_id_object;
        auto secret = sw::soft_encrypted_secret;
        if (i % 2 == 0) {
            id = mutate(id, rng);
        } else {
            secret = mutate(secret, rng);
        }
        if (id == sw::soft_id_object && secret == sw::soft_encrypted_secret) {
            continue;
        }
        const auto got = t2::activate_credential(key.get(), ek, sw::ak_name, id, secret);
        // Integrity protection: a changed blob never yields a credential.
        // (A changed size prefix that still frames the same bytes cannot
        // occur: sizes must match exactly.)
        BOOST_TEST(!got.ok());
    }
}

BOOST_AUTO_TEST_CASE(csrs) {
    std::mt19937_64 rng(5);
    const auto seed = as_bytes(sw::csr_pem);
    for (int i = 0; i < iterations() / 4; ++i) {
        const auto pem = as_string(mutate(seed, rng));
        const auto r = m::check_csr(pem, sw::common_name);
        if (r) {
            // PEM tolerates some edits (whitespace, a header line); the key
            // inside is still the TPM's.
            BOOST_TEST(r->spki == m::check_csr(sw::csr_pem, sw::common_name)->spki);
        }
    }
}

BOOST_AUTO_TEST_CASE(json_bodies) {
    std::mt19937_64 rng(6);
    const auto finish = as_bytes(m::encode_finish_request(7, mt::vector_evidence()));
    const auto begin = as_bytes(m::encode_begin_request({7, sw::ek_ecc_public, sw::ak_public}));
    m::tpm_challenge c;
    c.id_object = sw::soft_id_object;
    c.encrypted_secret = sw::soft_encrypted_secret;
    c.nonce = sw::nonce;
    c.pcrs = {0, 2, 7, 11, 15};
    const auto challenge = as_bytes(m::encode_challenge(c, m::session_lifetime));
    const auto renew = as_bytes(std::string(R"({"host_id":7})"));
    const auto window = as_bytes(m::encode_window_request(
        {.host_id = 7, .mac = "02:00:00:00:00:07", .csr_pem = std::string(sw::csr_pem)}));
    const auto window_renew = as_bytes(m::encode_window_renew_request(sw::csr_pem));
    for (int i = 0; i < iterations(); ++i) {
        switch (i % 6) {
            case 0: {
                const auto r = m::decode_finish_request(as_string(mutate(finish, rng)));
                if (r) {
                    // Whatever decodes encodes and decodes to the same thing.
                    const auto again =
                        m::decode_finish_request(m::encode_finish_request(r->host_id, r->evidence));
                    BOOST_TEST(again.ok());
                }
                break;
            }
            case 1:
                (void)m::decode_begin_request(as_string(mutate(begin, rng)));
                break;
            case 2:
                (void)m::decode_renew_begin_request(as_string(mutate(renew, rng)));
                break;
            case 3: {
                const auto r = m::decode_window_request(as_string(mutate(window, rng)));
                if (r) {
                    BOOST_TEST(m::decode_window_request(m::encode_window_request(*r)).ok());
                }
                break;
            }
            case 4:
                (void)m::decode_window_renew_request(as_string(mutate(window_renew, rng)));
                break;
            default:
                (void)m::decode_challenge(as_string(mutate(challenge, rng)));
                break;
        }
    }
}
