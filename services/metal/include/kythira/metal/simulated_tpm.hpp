// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file simulated_tpm.hpp
/// @brief A TPM 2.0 in software, enough to enroll: an endorsement key, an
///        attestation key, a TLS key, SHA-256 PCRs, ActivateCredential,
///        quote, certify and a CSR (.kiro/specs/metal-host-lifecycle/
///        task 8; the simulated hosts of task 4 use it).
///
/// It produces exactly the structures a real TPM does, so the data layer
/// cannot tell it from one by format, only by the EK the operator
/// registered. The unit tests check it against swtpm-recorded vectors. It
/// is also the reference for antikythera's helm, whose secure element
/// answers enrollment in these formats (ECC P-256 keys throughout).
///
/// Never part of a production path: the keys live in process memory.

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/tpm2_crypto.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <array>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::metal {

/// TPMA_OBJECT of the TCG default EK template (EK Credential Profile,
/// template L-1/L-2).
inline constexpr std::uint32_t ek_template_attributes =
    tpm2::attr::fixed_tpm | tpm2::attr::fixed_parent | tpm2::attr::sensitive_data_origin |
    tpm2::attr::admin_with_policy | tpm2::attr::restricted | tpm2::attr::decrypt;
/// TPMA_OBJECT `tpm2_createak` gives an attestation key.
inline constexpr std::uint32_t ak_attributes =
    tpm2::attr::fixed_tpm | tpm2::attr::fixed_parent | tpm2::attr::sensitive_data_origin |
    tpm2::attr::user_with_auth | tpm2::attr::restricted | tpm2::attr::sign;
/// TPMA_OBJECT of a TLS key: signing, unrestricted, never leaving the TPM.
inline constexpr std::uint32_t tls_key_attributes =
    tpm2::attr::fixed_tpm | tpm2::attr::fixed_parent | tpm2::attr::sensitive_data_origin |
    tpm2::attr::user_with_auth | tpm2::attr::sign;

namespace detail {

struct x509_name_free {
    void operator()(X509_NAME* p) const noexcept { X509_NAME_free(p); }
};

}  // namespace detail

/// The public area of a P-256 key as a TPM object. `restricted_decrypt`
/// gives it the EK template's symmetric algorithm (AES-128-CFB); signing
/// keys get ECDSA-SHA256.
[[nodiscard]] inline auto ecc_public_area(EVP_PKEY* key, std::uint32_t attributes)
    -> tpm2::public_area {
    tpm2::public_area p;
    p.type = tpm2::alg::ecc;
    p.name_alg = tpm2::alg::sha256;
    p.attributes = attributes;
    if ((attributes & tpm2::attr::decrypt) != 0) {
        p.symmetric = {tpm2::alg::aes, 128, tpm2::alg::cfb};
    } else {
        p.scheme = tpm2::alg::ecdsa;
        p.scheme_hash = tpm2::alg::sha256;
    }
    if ((attributes & tpm2::attr::admin_with_policy) != 0) {
        // The EK template's policy: PolicySecret(TPM_RH_ENDORSEMENT).
        p.auth_policy = {0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc,
                         0x8d, 0x46, 0xa5, 0xd7, 0x24, 0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52,
                         0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa};
    }
    p.curve_id = tpm2::curve::nist_p256;
    auto [x, y] = tpm2::detail::ec_point(key, 32);
    p.ecc_x = std::move(x);
    p.ecc_y = std::move(y);
    p.marshaled = tpm2::marshal_tpmt_public(p);
    return p;
}

/// `TPM2B_PUBLIC` of a public area.
[[nodiscard]] inline auto tpm2b_public(const tpm2::public_area& p) -> tpm2::bytes {
    tpm2::writer w;
    w.tpm2b(p.marshaled);
    return std::move(w).take();
}

/// A software TPM with P-256 keys.
class simulated_tpm {
public:
    simulated_tpm()
        : _ek(new_p256()),
          _ak(new_p256()),
          _tls(new_p256()),
          _ek_public(ecc_public_area(_ek.get(), ek_template_attributes)),
          _ak_public(ecc_public_area(_ak.get(), ak_attributes)),
          _tls_public(ecc_public_area(_tls.get(), tls_key_attributes)) {}

    /// The same TPM every time for `seed` (a simulated host's serial):
    /// its keys are derived from the seed, so an operator can register
    /// its endorsement key's hash (`simulated_ek_hash`) before the
    /// simulated host ever boots (task 8b-4). Each enrollment's fresh AK
    /// (`new_attestation_key`) is random as ever.
    explicit simulated_tpm(std::string_view seed)
        : _ek(seeded_p256(seed, "endorsement")),
          _ak(seeded_p256(seed, "attestation")),
          _tls(seeded_p256(seed, "tls")),
          _ek_public(ecc_public_area(_ek.get(), ek_template_attributes)),
          _ak_public(ecc_public_area(_ak.get(), ak_attributes)),
          _tls_public(ecc_public_area(_tls.get(), tls_key_attributes)) {}

    [[nodiscard]] auto ek_public() const -> const tpm2::public_area& { return _ek_public; }
    [[nodiscard]] auto ak_public() const -> const tpm2::public_area& { return _ak_public; }
    [[nodiscard]] auto tls_public() const -> const tpm2::public_area& { return _tls_public; }
    [[nodiscard]] auto tls_key() const -> EVP_PKEY* { return _tls.get(); }

    /// The attestation key `seed` and `label` derive, the same every time:
    /// a simulated host makes its boot's AK this way, so whichever member
    /// plays its renewal later holds the key it enrolled with.
    void seeded_attestation_key(std::string_view seed, std::string_view label) {
        _ak = seeded_p256(seed, label);
        _ak_public = ecc_public_area(_ak.get(), ak_attributes);
    }
    /// A fresh attestation key, as a host makes at each enrollment.
    void new_attestation_key() {
        _ak = new_p256();
        _ak_public = ecc_public_area(_ak.get(), ak_attributes);
    }

    /// The SHA-256 bank, every PCR zero until extended.
    void extend(unsigned pcr, tpm2::byte_view measurement) {
        auto& v = _pcrs[pcr];
        if (v.empty()) {
            v.assign(32, 0);
        }
        v = extend_pcr(v, tpm2::digest(tpm2::alg::sha256, measurement));
    }
    /// Sets a PCR to `value` outright: a simulated boot whose measurements
    /// end there (the simulated hosts boot the image the registry expects,
    /// whatever its recorded PCR 11). No real TPM can do this.
    void set_pcr(unsigned pcr, tpm2::bytes value) { _pcrs[pcr] = std::move(value); }
    [[nodiscard]] auto pcr(unsigned index) const -> tpm2::bytes {
        const auto it = _pcrs.find(index);
        return it == _pcrs.end() ? tpm2::bytes(32, 0) : it->second;
    }
    [[nodiscard]] auto pcrs(const std::vector<unsigned>& selection) const
        -> std::map<unsigned, tpm2::bytes> {
        std::map<unsigned, tpm2::bytes> out;
        for (const auto p : selection) {
            out.emplace(p, pcr(p));
        }
        return out;
    }

    /// ActivateCredential for the current AK.
    [[nodiscard]] auto activate(const tpm_challenge& c) const -> tpm2::decoded<tpm2::bytes> {
        return tpm2::activate_credential(_ek.get(), _ek_public, tpm2::name_of(_ak_public),
                                         c.id_object, c.encrypted_secret);
    }

    /// TPM2_Quote over `selection` (SHA-256 bank) with `nonce`: the
    /// `TPMS_ATTEST` and the AK's `TPMT_SIGNATURE`.
    [[nodiscard]] auto quote(tpm2::byte_view nonce, const std::vector<unsigned>& selection) const
        -> std::pair<tpm2::bytes, tpm2::bytes> {
        tpm2::writer w;
        header(w, tpm2::st::attest_quote, nonce);
        w.u32(1);
        w.u16(tpm2::alg::sha256);
        w.u8(3);
        std::array<std::uint8_t, 3> select{};
        tpm2::bytes concat;
        for (const auto p : selection) {
            select.at(p / 8) |= static_cast<std::uint8_t>(1U << (p % 8));
        }
        for (unsigned p = 0; p < 24; ++p) {
            if ((select.at(p / 8) & (1U << (p % 8))) != 0) {
                const auto v = pcr(p);
                concat.insert(concat.end(), v.begin(), v.end());
            }
        }
        w.raw(select);
        w.tpm2b(tpm2::digest(tpm2::alg::sha256, concat));
        auto attest = std::move(w).take();
        return {attest, sign(attest)};
    }

    /// TPM2_Certify of `key` by the AK.
    [[nodiscard]] auto certify(const tpm2::public_area& key) const
        -> std::pair<tpm2::bytes, tpm2::bytes> {
        tpm2::writer w;
        header(w, tpm2::st::attest_certify, {});
        w.tpm2b(tpm2::name_of(key));
        w.tpm2b(tpm2::name_of(key));  // qualified name: not checked by the data layer
        auto attest = std::move(w).take();
        return {attest, sign(attest)};
    }

    /// A CSR for `common_name` signed by `key` (the TLS key by default).
    [[nodiscard]] auto csr(std::string_view common_name, EVP_PKEY* key = nullptr) const
        -> std::string {
        return make_csr(common_name, key == nullptr ? _tls.get() : key);
    }

    /// Everything a host (or, naming `service`, its service VM) sends to
    /// finish an enrollment or renewal.
    [[nodiscard]] auto evidence(const tpm_challenge& c, std::uint64_t host_id,
                                std::string_view service = {}) const -> tpm_evidence {
        tpm_evidence e;
        if (!c.id_object.empty()) {
            auto cred = activate(c);
            if (!cred) {
                throw std::runtime_error("simulated ActivateCredential: " + cred.error());
            }
            e.credential = *cred;
        }
        std::tie(e.quote_attest, e.quote_signature) = quote(c.nonce, c.pcrs);
        e.pcr_values = pcrs(c.pcrs);
        e.key_public = tpm2b_public(_tls_public);
        std::tie(e.certify_attest, e.certify_signature) = certify(_tls_public);
        e.csr_pem = csr(service.empty() ? host_common_name(host_id)
                                        : service_common_name(host_id, service));
        return e;
    }

    /// A fresh P-256 key.
    /// A P-256 key whose private scalar is SHA-256(label, 0, seed) reduced
    /// into [1, n-1].
    [[nodiscard]] static auto seeded_p256(std::string_view seed, std::string_view label)
        -> tpm2::pkey_ptr {
        tpm2::bytes material(label.begin(), label.end());
        material.push_back(0);
        material.insert(material.end(), seed.begin(), seed.end());
        const auto d = tpm2::digest(tpm2::alg::sha256, material);
        const std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> group(
            EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1), &EC_GROUP_free);
        const std::unique_ptr<BIGNUM, decltype(&BN_free)> priv(
            BN_bin2bn(d.data(), static_cast<int>(d.size()), nullptr), &BN_free);
        const std::unique_ptr<BIGNUM, decltype(&BN_free)> order(BN_new(), &BN_free);
        const std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), &BN_CTX_free);
        if (!group || !priv || !order || !ctx ||
            EC_GROUP_get_order(group.get(), order.get(), ctx.get()) != 1 ||
            BN_sub_word(order.get(), 1) != 1 ||
            BN_nnmod(priv.get(), priv.get(), order.get(), ctx.get()) != 1 ||
            BN_add_word(priv.get(), 1) != 1) {
            throw std::runtime_error("seeded P-256 key: scalar");
        }
        const std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> pub(EC_POINT_new(group.get()),
                                                                      &EC_POINT_free);
        if (!pub ||
            EC_POINT_mul(group.get(), pub.get(), priv.get(), nullptr, nullptr, ctx.get()) != 1) {
            throw std::runtime_error("seeded P-256 key: point");
        }
        tpm2::bytes pub_octets(65);
        if (EC_POINT_point2oct(group.get(), pub.get(), POINT_CONVERSION_UNCOMPRESSED,
                               pub_octets.data(), pub_octets.size(), ctx.get()) != 65) {
            throw std::runtime_error("seeded P-256 key: encoding");
        }
        const std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(
            OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free);
        if (!bld ||
            OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0) !=
                1 ||
            OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, priv.get()) != 1 ||
            OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub_octets.data(),
                                             pub_octets.size()) != 1) {
            throw std::runtime_error("seeded P-256 key: parameters");
        }
        const std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(
            OSSL_PARAM_BLD_to_param(bld.get()), &OSSL_PARAM_free);
        const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> pctx(
            EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), &EVP_PKEY_CTX_free);
        EVP_PKEY* raw = nullptr;
        if (!params || !pctx || EVP_PKEY_fromdata_init(pctx.get()) != 1 ||
            EVP_PKEY_fromdata(pctx.get(), &raw, EVP_PKEY_KEYPAIR, params.get()) != 1) {
            throw std::runtime_error("seeded P-256 key: import");
        }
        return tpm2::pkey_ptr(raw);
    }

    [[nodiscard]] static auto new_p256() -> tpm2::pkey_ptr {
        tpm2::pkey_ptr k(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
        if (!k) {
            throw std::runtime_error("P-256 key generation failed");
        }
        return k;
    }

    /// A CSR for `common_name` signed by `key`.
    [[nodiscard]] static auto make_csr(std::string_view common_name, EVP_PKEY* key) -> std::string {
        std::unique_ptr<X509_REQ, detail::x509_req_free> req(X509_REQ_new());
        std::unique_ptr<X509_NAME, detail::x509_name_free> name(X509_NAME_new());
        if (!req || !name ||
            X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_UTF8,
                                       reinterpret_cast<const unsigned char*>(common_name.data()),
                                       static_cast<int>(common_name.size()), -1, 0) != 1 ||
            X509_REQ_set_subject_name(req.get(), name.get()) != 1 ||
            X509_REQ_set_pubkey(req.get(), key) != 1 ||
            X509_REQ_sign(req.get(), key, EVP_sha256()) <= 0) {
            throw std::runtime_error("CSR construction failed");
        }
        std::unique_ptr<BIO, detail::bio_free> bio(BIO_new(BIO_s_mem()));
        if (!bio || PEM_write_bio_X509_REQ(bio.get(), req.get()) != 1) {
            throw std::runtime_error("CSR encoding failed");
        }
        char* data = nullptr;
        const long n = BIO_get_mem_data(bio.get(), &data);
        return {data, static_cast<std::size_t>(n)};
    }

private:
    void header(tpm2::writer& w, std::uint16_t type, tpm2::byte_view nonce) const {
        w.u32(tpm2::generated_value);
        w.u16(type);
        w.tpm2b(tpm2::name_of(_ak_public));  // qualified signer
        w.tpm2b(nonce);
        for (int i = 0; i < 8; ++i) {
            w.u8(0);  // clock
        }
        w.u32(1);  // resetCount
        w.u32(0);  // restartCount
        w.u8(1);   // safe
        for (int i = 0; i < 8; ++i) {
            w.u8(0);  // firmwareVersion
        }
    }

    [[nodiscard]] auto sign(tpm2::byte_view message) const -> tpm2::bytes {
        std::unique_ptr<EVP_MD_CTX, tpm2::detail::md_ctx_free> ctx(EVP_MD_CTX_new());
        std::size_t n = 0;
        if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, _ak.get()) != 1 ||
            EVP_DigestSign(ctx.get(), nullptr, &n, message.data(), message.size()) != 1) {
            throw std::runtime_error("AK signing failed");
        }
        tpm2::bytes der(n);
        if (EVP_DigestSign(ctx.get(), der.data(), &n, message.data(), message.size()) != 1) {
            throw std::runtime_error("AK signing failed");
        }
        der.resize(n);
        const unsigned char* p = der.data();
        ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
        if (sig == nullptr) {
            throw std::runtime_error("AK signature does not decode");
        }
        tpm2::bytes r(32);
        tpm2::bytes s(32);
        BN_bn2binpad(ECDSA_SIG_get0_r(sig), r.data(), 32);
        BN_bn2binpad(ECDSA_SIG_get0_s(sig), s.data(), 32);
        ECDSA_SIG_free(sig);
        tpm2::writer w;
        w.u16(tpm2::alg::ecdsa);
        w.u16(tpm2::alg::sha256);
        w.tpm2b(r);
        w.tpm2b(s);
        return std::move(w).take();
    }

    tpm2::pkey_ptr _ek;
    tpm2::pkey_ptr _ak;
    tpm2::pkey_ptr _tls;
    tpm2::public_area _ek_public;
    tpm2::public_area _ak_public;
    tpm2::public_area _tls_public;
    std::map<unsigned, tpm2::bytes> _pcrs;
};

/// The endorsement key hash to register for the simulated host whose TPM
/// is seeded with `seed` (task 8b-4).
[[nodiscard]] inline auto simulated_ek_hash(std::string_view seed) -> tpm2::bytes {
    return ek_hash(simulated_tpm(seed).ek_public());
}

}  // namespace kythira::metal
