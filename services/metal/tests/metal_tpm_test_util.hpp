// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Helpers the metal TPM tests share: span views of the swtpm vectors, the
// derived software endorsement key tpm2-tools made a credential for, and a
// PCR policy matching what the generator measured.

#include "metal_tpm_vectors.hpp"

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/simulated_tpm.hpp>
#include <kythira/metal/tpm2_crypto.hpp>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace kythira::metal::test {

namespace t2 = kythira::metal::tpm2;

inline auto sha256(std::string_view s) -> t2::bytes {
    return t2::digest(t2::alg::sha256,
                      t2::byte_view(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
}

// The P-256 key whose private scalar is SHA-256 of the generator's label
// (reduced mod n, which the digest never reaches in practice), with the
// public point the generator recorded.
inline auto soft_ek_key() -> t2::pkey_ptr {
    const auto d = sha256(swtpm::soft_ek_label);
    std::unique_ptr<BIGNUM, t2::detail::bn_free> priv(
        BN_bin2bn(d.data(), static_cast<int>(d.size()), nullptr));
    t2::bytes point{0x04};
    point.insert(point.end(), swtpm::soft_ek_x.begin(), swtpm::soft_ek_x.end());
    point.insert(point.end(), swtpm::soft_ek_y.begin(), swtpm::soft_ek_y.end());
    std::unique_ptr<OSSL_PARAM_BLD, t2::detail::param_bld_free> bld(OSSL_PARAM_BLD_new());
    OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
    OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, priv.get());
    OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(),
                                     point.size());
    std::unique_ptr<OSSL_PARAM, t2::detail::param_free> params(OSSL_PARAM_BLD_to_param(bld.get()));
    std::unique_ptr<EVP_PKEY_CTX, t2::detail::pkey_ctx_free> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* raw = nullptr;
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_KEYPAIR, params.get()) != 1) {
        throw std::runtime_error("soft EK does not load");
    }
    return t2::pkey_ptr(raw);
}

// The PCR policy the generator's measurements satisfy, before the firmware
// PCRs are pinned.
inline auto vector_policy() -> pcr_policy {
    pcr_policy p;
    p.image[image_pcr] = measured_value(
        {sha256("kythira host image uki .linux"), sha256("kythira host image uki .initrd")});
    p.provisioning = provisioning_pcr_value(swtpm::provisioning_file);
    return p;
}

inline auto vector_pcrs() -> std::map<unsigned, t2::bytes> {
    return {{0, swtpm::pcr0},
            {2, swtpm::pcr2},
            {7, swtpm::pcr7},
            {11, swtpm::pcr11},
            {15, swtpm::pcr15}};
}

// The session the data layer would have committed for the swtpm vectors:
// the generator's fixed credential and nonce.
inline auto vector_session(const pcr_policy& policy, clock_type::time_point now) -> tpm_session {
    tpm_session s;
    s.host_id = 7;
    s.ek_public = swtpm::ek_ecc_public;
    s.ak_public = swtpm::ak_public;
    s.credential_digest = t2::digest(t2::alg::sha256, swtpm::credential);
    s.nonce = swtpm::nonce;
    s.pcrs = policy.selection();
    s.expires = now + session_lifetime;
    return s;
}

inline auto vector_evidence() -> tpm_evidence {
    tpm_evidence e;
    e.credential = swtpm::credential;
    e.quote_attest = swtpm::quote_attest;
    e.quote_signature = swtpm::quote_signature;
    e.pcr_values = vector_pcrs();
    e.key_public = swtpm::tls_public;
    e.certify_attest = swtpm::certify_attest;
    e.certify_signature = swtpm::certify_signature;
    e.csr_pem = std::string(swtpm::csr_pem);
    return e;
}

}  // namespace kythira::metal::test
