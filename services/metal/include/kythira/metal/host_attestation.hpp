// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file host_attestation.hpp
/// @brief A role image's half of TPM enrollment, spoken straight to the
///        machine's TPM (.kiro/specs/metal-host-lifecycle/ task 7a,
///        Requirements 6.1-6.5).
///
/// `host_tpm.hpp` gave the discovery image CreatePrimary and the PCR
/// commands; this adds what enrollment needs, in the same raw form so the
/// image carries no TSS:
///
/// - the attestation key and the TLS key as *primary* keys of the owner
///   hierarchy (`TPM2_CreatePrimary` with the attributes `enrollment.hpp`
///   requires). A primary key is derived from the hierarchy's seed and
///   its template, so a template whose `unique` field is fresh randomness
///   gives a fresh key, and the same template gives the same key again in
///   any later process: the init writes the `unique` value beside the
///   certificate, and whatever uses the key after it recreates the key
///   from it with no persistent TPM handle and no key file to steal (the
///   TPM's owner seed never leaves it);
/// - `TPM2_ActivateCredential` of the data layer's challenge, the EK's
///   use authorized by a policy session that satisfies its
///   `PolicySecret(TPM_RH_ENDORSEMENT)` policy;
/// - `TPM2_Quote` of the challenge's PCRs, `TPM2_Certify` of the TLS key
///   by the AK, and `TPM2_Sign` with the TLS key, which signs the CSR.
///
/// Every key and session is in the empty-password owner and endorsement
/// hierarchies a fresh machine has; `/dev/tpmrm0` flushes the transient
/// handles when the init exits.

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/tpm2_crypto.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal::host_tpm {

namespace cc {
inline constexpr std::uint32_t activate_credential = 0x00000147;
inline constexpr std::uint32_t certify = 0x00000148;
inline constexpr std::uint32_t policy_secret = 0x00000151;
inline constexpr std::uint32_t quote = 0x00000158;
inline constexpr std::uint32_t sign = 0x0000015D;
inline constexpr std::uint32_t start_auth_session = 0x00000176;
}  // namespace cc

inline constexpr std::uint32_t rh_owner = 0x40000001;
inline constexpr std::uint32_t rh_null = 0x40000007;
inline constexpr std::uint8_t session_policy = 0x01;
inline constexpr std::uint16_t st_hashcheck = 0x8024;

/// A primary signing key's template: ECC P-256 with a SHA-256 name,
/// `attributes`, `scheme` (ECDSA with SHA-256, or none for a key whose
/// every use names it) and `unique` as its X coordinate: 32 bytes, fresh
/// for a new key, the same to get the same key back.
[[nodiscard]] inline auto signing_key_template(std::uint32_t attributes, std::uint16_t scheme,
                                               byte_view unique) -> tpm2::public_area {
    tpm2::public_area p;
    p.type = tpm2::alg::ecc;
    p.name_alg = tpm2::alg::sha256;
    p.attributes = attributes;
    p.symmetric = {tpm2::alg::null, 0, tpm2::alg::null};
    p.scheme = scheme;
    p.scheme_hash = scheme == tpm2::alg::null ? tpm2::alg::null : tpm2::alg::sha256;
    p.curve_id = tpm2::curve::nist_p256;
    p.ecc_x.assign(unique.begin(), unique.end());
    p.ecc_y.assign(32, 0);
    p.marshaled = tpm2::marshal_tpmt_public(p);
    return p;
}

/// The attestation key's template (`ak_attributes`: restricted signing,
/// fixed to the TPM; ECDSA with SHA-256).
[[nodiscard]] inline auto attestation_key_template(byte_view unique) -> tpm2::public_area {
    return signing_key_template(ak_attributes, tpm2::alg::ecdsa, unique);
}

/// The TLS key's template (`tls_key_attributes`: unrestricted signing,
/// fixed to the TPM; the scheme named at each `TPM2_Sign`).
[[nodiscard]] inline auto tls_key_template(byte_view unique) -> tpm2::public_area {
    return signing_key_template(tls_key_attributes, tpm2::alg::null, unique);
}

/// 32 random bytes from OpenSSL's generator, for a fresh key's `unique`
/// or a session's caller nonce.
[[nodiscard]] inline auto random_bytes(std::size_t n = 32) -> decoded<bytes> {
    bytes out(n);
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        return decoded<bytes>::fail("no randomness for a TPM key or nonce");
    }
    return out;
}

namespace detail {

/// An authorization area: the empty password for each of `passwords`
/// handles, then, if `policy_session` is not zero, that policy session
/// with `nonce` and no HMAC (its policy holds no PolicyAuthValue), not
/// continued.
inline void authorizations(tpm2::writer& w, int passwords, std::uint32_t policy_session = 0,
                           byte_view nonce = {}) {
    std::uint32_t size = 9U * static_cast<std::uint32_t>(passwords);
    if (policy_session != 0) {
        size += 4U + 2U + static_cast<std::uint32_t>(nonce.size()) + 1U + 2U;
    }
    w.u32(size);
    for (int i = 0; i < passwords; ++i) {
        w.u32(rs_pw);
        w.u16(0);
        w.u8(0);
        w.u16(0);
    }
    if (policy_session != 0) {
        w.u32(policy_session);
        w.tpm2b(nonce);
        w.u8(0);  // continueSession clear: the TPM flushes it after this use
        w.u16(0);
    }
}

/// The parameter area of a successful response to a command with
/// sessions, after `handles` returned handles: its bytes, or why there
/// are none.
inline auto parameters(byte_view response, int handles, std::string_view what) -> decoded<bytes> {
    tpm2::reader r(response);
    auto h = read_header(r, response.size());
    if (!h.ok()) {
        return decoded<bytes>::fail(std::string(what) + ": " + h.error());
    }
    if (h->code != 0) {
        return decoded<bytes>::fail(std::string(what) + ": response code " + hex32(h->code));
    }
    if (h->tag != st_sessions) {
        return decoded<bytes>::fail(std::string(what) + ": response without its session area");
    }
    for (int i = 0; i < handles; ++i) {
        (void)r.u32();
    }
    const auto size = r.u32();
    auto params = r.take(size);
    if (r.failed()) {
        return decoded<bytes>::fail(std::string(what) + ": truncated response");
    }
    return params;
}

/// A `TPMS_ATTEST` and its `TPMT_SIGNATURE` from a Quote or Certify
/// response's parameters.
inline auto attest_and_signature(byte_view params, std::string_view what)
    -> decoded<std::pair<bytes, bytes>> {
    tpm2::reader r(params);
    auto attest = r.tpm2b();
    if (r.failed() || attest.empty()) {
        return decoded<std::pair<bytes, bytes>>::fail(std::string(what) + ": no attestation");
    }
    bytes signature(params.begin() + static_cast<std::ptrdiff_t>(r.position()), params.end());
    if (auto s = tpm2::parse_signature(signature); !s.ok()) {
        return decoded<std::pair<bytes, bytes>>::fail(std::string(what) + ": " + s.error());
    }
    return std::pair{std::move(attest), std::move(signature)};
}

}  // namespace detail

/// `TPM2_StartAuthSession`: an unbound, unsalted policy session hashing
/// with SHA-256, `nonce` the caller's first nonce.
[[nodiscard]] inline auto start_policy_session_command(byte_view nonce) -> bytes {
    detail::command c(st_no_sessions, cc::start_auth_session);
    auto& w = c.body();
    w.u32(rh_null);  // tpmKey
    w.u32(rh_null);  // bind
    w.tpm2b(nonce);
    w.u16(0);  // encryptedSalt
    w.u8(session_policy);
    w.u16(tpm2::alg::null);  // symmetric
    w.u16(tpm2::alg::sha256);
    return std::move(c).take();
}

/// The session handle of a `TPM2_StartAuthSession` response.
[[nodiscard]] inline auto parse_start_auth_session_response(byte_view response)
    -> decoded<std::uint32_t> {
    tpm2::reader r(response);
    auto h = detail::read_header(r, response.size());
    if (!h.ok()) {
        return decoded<std::uint32_t>::fail("TPM2_StartAuthSession: " + h.error());
    }
    if (h->code != 0) {
        return decoded<std::uint32_t>::fail("TPM2_StartAuthSession: response code " +
                                            detail::hex32(h->code));
    }
    const auto handle = r.u32();
    (void)r.tpm2b();  // nonceTPM
    if (r.failed()) {
        return decoded<std::uint32_t>::fail("TPM2_StartAuthSession: truncated response");
    }
    return handle;
}

/// `TPM2_PolicySecret(TPM_RH_ENDORSEMENT, session)` under the empty
/// endorsement password: what the default EK policy asks for.
[[nodiscard]] inline auto policy_secret_command(std::uint32_t session) -> bytes {
    detail::command c(st_sessions, cc::policy_secret);
    auto& w = c.body();
    w.u32(rh_endorsement);
    w.u32(session);
    detail::authorizations(w, 1);
    w.u16(0);  // nonceTPM
    w.u16(0);  // cpHashA
    w.u16(0);  // policyRef
    w.u32(0);  // expiration
    return std::move(c).take();
}

/// `TPM2_ActivateCredential(ak, ek)`: the AK under the empty password, the
/// EK under `session` (satisfied by `policy_secret_command`).
/// `id_object` and `encrypted_secret` are the challenge's `TPM2B`s, size
/// prefixes included.
[[nodiscard]] inline auto activate_credential_command(std::uint32_t ak, std::uint32_t ek,
                                                      std::uint32_t session, byte_view nonce,
                                                      byte_view id_object,
                                                      byte_view encrypted_secret) -> bytes {
    detail::command c(st_sessions, cc::activate_credential);
    auto& w = c.body();
    w.u32(ak);
    w.u32(ek);
    detail::authorizations(w, 1, session, nonce);
    w.raw(id_object);
    w.raw(encrypted_secret);
    return std::move(c).take();
}

/// The credential a `TPM2_ActivateCredential` response recovered.
[[nodiscard]] inline auto parse_activate_credential_response(byte_view response) -> decoded<bytes> {
    auto p = detail::parameters(response, 0, "TPM2_ActivateCredential");
    if (!p.ok()) {
        return p;
    }
    tpm2::reader r(*p);
    auto credential = r.tpm2b();
    if (r.failed() || credential.empty()) {
        return decoded<bytes>::fail("TPM2_ActivateCredential: no credential");
    }
    return credential;
}

/// `TPM2_Quote(ak)` of the SHA-256 `pcrs` with `nonce` as qualifying
/// data, in the AK's own scheme.
[[nodiscard]] inline auto quote_command(std::uint32_t ak, byte_view nonce,
                                        const std::vector<unsigned>& pcrs) -> bytes {
    detail::command c(st_sessions, cc::quote);
    auto& w = c.body();
    w.u32(ak);
    detail::authorizations(w, 1);
    w.tpm2b(nonce);
    w.u16(tpm2::alg::null);  // inScheme: the key's
    w.u32(1);
    w.u16(tpm2::alg::sha256);
    w.u8(3);
    std::array<std::uint8_t, 3> select{};
    for (const auto p : pcrs) {
        if (p < 24) {
            select.at(p / 8) |= static_cast<std::uint8_t>(1U << (p % 8));
        }
    }
    w.raw(select);
    return std::move(c).take();
}

/// `TPM2_Certify(key, ak)`: the AK attests `key`'s name, with no
/// qualifying data (enrollment's quote gives freshness).
[[nodiscard]] inline auto certify_command(std::uint32_t key, std::uint32_t ak) -> bytes {
    detail::command c(st_sessions, cc::certify);
    auto& w = c.body();
    w.u32(key);
    w.u32(ak);
    detail::authorizations(w, 2);
    w.u16(0);                // qualifyingData
    w.u16(tpm2::alg::null);  // inScheme: the AK's
    return std::move(c).take();
}

/// The `TPMS_ATTEST` and `TPMT_SIGNATURE` of a Quote or Certify response.
[[nodiscard]] inline auto parse_attest_response(byte_view response, std::string_view what)
    -> decoded<std::pair<bytes, bytes>> {
    auto p = detail::parameters(response, 0, what);
    if (!p.ok()) {
        return decoded<std::pair<bytes, bytes>>::fail(p.error());
    }
    return detail::attest_and_signature(*p, what);
}

/// `TPM2_Sign(key, sha256_digest)` with ECDSA over SHA-256 and the null
/// ticket an unrestricted key accepts.
[[nodiscard]] inline auto sign_command(std::uint32_t key, byte_view sha256_digest) -> bytes {
    detail::command c(st_sessions, cc::sign);
    auto& w = c.body();
    w.u32(key);
    detail::authorizations(w, 1);
    w.tpm2b(sha256_digest);
    w.u16(tpm2::alg::ecdsa);
    w.u16(tpm2::alg::sha256);
    w.u16(st_hashcheck);
    w.u32(rh_null);
    w.u16(0);
    return std::move(c).take();
}

/// The DER `ECDSA-Sig-Value` of a `TPM2_Sign` response.
[[nodiscard]] inline auto parse_sign_response(byte_view response) -> decoded<bytes> {
    auto p = detail::parameters(response, 0, "TPM2_Sign");
    if (!p.ok()) {
        return p;
    }
    auto s = tpm2::parse_signature(*p);
    if (!s.ok()) {
        return decoded<bytes>::fail("TPM2_Sign: " + s.error());
    }
    if (s->sig_alg != tpm2::alg::ecdsa) {
        return decoded<bytes>::fail("TPM2_Sign: not an ECDSA signature");
    }
    return tpm2::detail::ecdsa_der(s->ecdsa_r, s->ecdsa_s);
}

/// `tpm` resending a command the TPM answered with a warning that asks
/// for it again (`TPM_RC_RETRY`, `TPM_RC_YIELDED`, `TPM_RC_TESTING`), up
/// to `attempts` times: TPMs give `TPM_RC_RETRY` when an operation such
/// as an ECC decryption could not start, and expect the caller to resend.
[[nodiscard]] inline auto retrying(transport tpm, int attempts = 16) -> transport {
    return [tpm = std::move(tpm), attempts](byte_view command) -> decoded<bytes> {
        for (int i = 1;; ++i) {
            auto r = tpm(command);
            if (!r.ok() || i == attempts) {
                return r;
            }
            auto code = response_code(*r);
            if (!code.ok() || (*code != 0x922U && *code != 0x908U && *code != 0x90AU)) {
                return r;
            }
        }
    };
}

/// A primary key made with `tmpl` under `hierarchy`.
[[nodiscard]] inline auto create_primary(const transport& tpm, std::uint32_t hierarchy,
                                         const tpm2::public_area& tmpl)
    -> decoded<created_primary> {
    auto r = tpm(create_primary_command(hierarchy, tmpl));
    if (!r.ok()) {
        return decoded<created_primary>::fail(r.error());
    }
    return parse_create_primary_response(*r);
}

/// The keys of one enrollment, loaded in the TPM: the EK, a fresh AK and
/// the TLS key, with the `unique` values that make the AK and TLS key
/// again.
struct enrollment_keys {
    created_primary ek;
    created_primary ak;
    created_primary tls;
    bytes ak_unique;
    bytes tls_unique;
};

/// Loads the EK and makes the AK and TLS key from `ak_unique` and
/// `tls_unique` (fresh randomness when empty).
[[nodiscard]] inline auto load_enrollment_keys(const transport& tpm, bytes ak_unique = {},
                                               bytes tls_unique = {}) -> decoded<enrollment_keys> {
    using result = decoded<enrollment_keys>;
    for (auto* u : {&ak_unique, &tls_unique}) {
        if (u->empty()) {
            auto fresh = random_bytes();
            if (!fresh.ok()) {
                return result::fail(fresh.error());
            }
            *u = std::move(fresh).value();
        }
        if (u->size() != 32) {
            return result::fail("a key's unique value is not 32 bytes");
        }
    }
    enrollment_keys k;
    auto ek = create_primary(tpm, rh_endorsement, ek_template());
    if (!ek.ok()) {
        return result::fail("the endorsement key: " + ek.error());
    }
    auto ak = create_primary(tpm, rh_owner, attestation_key_template(ak_unique));
    if (!ak.ok()) {
        return result::fail("the attestation key: " + ak.error());
    }
    auto tls = create_primary(tpm, rh_owner, tls_key_template(tls_unique));
    if (!tls.ok()) {
        return result::fail("the TLS key: " + tls.error());
    }
    k.ek = std::move(ek).value();
    k.ak = std::move(ak).value();
    k.tls = std::move(tls).value();
    k.ak_unique = std::move(ak_unique);
    k.tls_unique = std::move(tls_unique);
    return k;
}

/// Flushes `k`'s three objects. `/dev/tpmrm0` does as much when its file
/// closes; a TPM without a resource manager holds only three loaded
/// objects, so a caller making the keys twice flushes between.
inline void unload(const transport& tpm, const enrollment_keys& k) {
    for (const auto h : {k.tls.handle, k.ak.handle, k.ek.handle}) {
        (void)tpm(flush_context_command(h));
    }
}

/// ActivateCredential of `challenge` with the EK and AK of `k`.
[[nodiscard]] inline auto activate(const transport& tpm, const enrollment_keys& k,
                                   const tpm_challenge& challenge) -> decoded<bytes> {
    auto nonce = random_bytes();
    if (!nonce.ok()) {
        return nonce;
    }
    auto started = tpm(start_policy_session_command(*nonce));
    if (!started.ok()) {
        return started;
    }
    auto session = parse_start_auth_session_response(*started);
    if (!session.ok()) {
        return decoded<bytes>::fail(session.error());
    }
    if (auto p = run(tpm, policy_secret_command(*session), "TPM2_PolicySecret"); !p.ok()) {
        (void)tpm(flush_context_command(*session));
        return p;
    }
    auto next = random_bytes();
    if (!next.ok()) {
        return next;
    }
    auto r = tpm(activate_credential_command(k.ak.handle, k.ek.handle, *session, *next,
                                             challenge.id_object, challenge.encrypted_secret));
    if (!r.ok()) {
        return r;
    }
    return parse_activate_credential_response(*r);
}

/// A PEM CSR for `common_name` whose key is `key_public` and whose
/// signature `sign` makes over the SHA-256 of the request's DER body:
/// the TLS key signs it in the TPM.
template<typename Signer>
[[nodiscard]] inline auto tpm_signed_csr(std::string_view common_name,
                                         const tpm2::public_area& key_public, const Signer& sign)
    -> decoded<std::string> {
    using result = decoded<std::string>;
    auto pub = tpm2::public_key(key_public);
    if (!pub.ok()) {
        return result::fail("the TLS key: " + pub.error());
    }
    std::unique_ptr<X509_REQ, metal::detail::x509_req_free> req(X509_REQ_new());
    std::unique_ptr<X509_NAME, metal::detail::x509_name_free> name(X509_NAME_new());
    if (!req || !name ||
        X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char*>(common_name.data()),
                                   static_cast<int>(common_name.size()), -1, 0) != 1 ||
        X509_REQ_set_version(req.get(), 0) != 1 ||
        X509_REQ_set_subject_name(req.get(), name.get()) != 1 ||
        X509_REQ_set_pubkey(req.get(), pub->get()) != 1) {
        return result::fail("the CSR's body");
    }
    unsigned char* tbs = nullptr;
    const int n = i2d_re_X509_REQ_tbs(req.get(), &tbs);
    if (n <= 0) {
        return result::fail("the CSR's body does not encode");
    }
    const bytes body(tbs, tbs + n);
    OPENSSL_free(tbs);
    decoded<bytes> signed_by = sign(tpm2::digest(tpm2::alg::sha256, body));
    if (!signed_by.ok()) {
        return result::fail(signed_by.error());
    }
    bytes der = std::move(signed_by).value();
    X509_ALGOR* alg = X509_ALGOR_new();
    ASN1_BIT_STRING* bits = ASN1_BIT_STRING_new();
    if (alg == nullptr || bits == nullptr ||
        X509_ALGOR_set0(alg, OBJ_nid2obj(NID_ecdsa_with_SHA256), V_ASN1_UNDEF, nullptr) != 1 ||
        ASN1_BIT_STRING_set(bits, der.data(), static_cast<int>(der.size())) != 1) {
        X509_ALGOR_free(alg);
        ASN1_BIT_STRING_free(bits);
        return result::fail("the CSR's signature");
    }
    // A signature has no unused bits; say so rather than let DER trim them.
    bits->flags &= ~(ASN1_STRING_FLAG_BITS_LEFT | 0x07L);
    bits->flags |= ASN1_STRING_FLAG_BITS_LEFT;
    if (X509_REQ_set1_signature_algo(req.get(), alg) != 1) {
        X509_ALGOR_free(alg);
        ASN1_BIT_STRING_free(bits);
        return result::fail("the CSR's signature algorithm");
    }
    X509_ALGOR_free(alg);
    X509_REQ_set0_signature(req.get(), bits);
    if (X509_REQ_verify(req.get(), pub->get()) != 1) {
        return result::fail("the TPM's signature does not verify the CSR");
    }
    std::unique_ptr<BIO, metal::detail::bio_free> bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_X509_REQ(bio.get(), req.get()) != 1) {
        return result::fail("the CSR does not encode");
    }
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio.get(), &data);
    return std::string(data, static_cast<std::size_t>(size));
}

/// Everything a finish sends, made in the TPM: the credential (when the
/// challenge has one), the quote and its PCR values, the TLS key with the
/// AK's certify of it, and a CSR for `common_name` signed by the TLS key.
[[nodiscard]] inline auto evidence(const transport& tpm, const enrollment_keys& k,
                                   const tpm_challenge& challenge, std::string_view common_name)
    -> decoded<tpm_evidence> {
    using result = decoded<tpm_evidence>;
    tpm_evidence e;
    if (!challenge.id_object.empty()) {
        auto cred = activate(tpm, k, challenge);
        if (!cred.ok()) {
            return result::fail(cred.error());
        }
        e.credential = std::move(cred).value();
    }
    auto q = tpm(quote_command(k.ak.handle, challenge.nonce, challenge.pcrs));
    if (!q.ok()) {
        return result::fail(q.error());
    }
    auto quoted = parse_attest_response(*q, "TPM2_Quote");
    if (!quoted.ok()) {
        return result::fail(quoted.error());
    }
    std::tie(e.quote_attest, e.quote_signature) = std::move(quoted).value();
    for (const auto p : challenge.pcrs) {
        auto v = read_pcr(tpm, p);
        if (!v.ok()) {
            return result::fail(v.error());
        }
        e.pcr_values.emplace(p, std::move(v).value());
    }
    e.key_public = tpm2b_public(k.tls.public_area);
    auto c = tpm(certify_command(k.tls.handle, k.ak.handle));
    if (!c.ok()) {
        return result::fail(c.error());
    }
    auto certified = parse_attest_response(*c, "TPM2_Certify");
    if (!certified.ok()) {
        return result::fail(certified.error());
    }
    std::tie(e.certify_attest, e.certify_signature) = std::move(certified).value();
    auto csr = tpm_signed_csr(common_name, k.tls.public_area, [&](const bytes& d) {
        auto s = tpm(sign_command(k.tls.handle, d));
        if (!s.ok()) {
            return s;
        }
        return parse_sign_response(*s);
    });
    if (!csr.ok()) {
        return result::fail(csr.error());
    }
    e.csr_pem = std::move(csr).value();
    return e;
}

}  // namespace kythira::metal::host_tpm
