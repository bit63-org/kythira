// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file tpm2_crypto.hpp
/// @brief The TPM 2.0 cryptography the data layer does for enrollment:
///        object names, KDFa and KDFe, MakeCredential, and checking a
///        signature made by a TPM key (.kiro/specs/metal-host-lifecycle/
///        task 8, Requirement 6.1).
///
/// MakeCredential is TPM 2.0 Library Part 1, section 24 ("Credential
/// Protection"), done in software with OpenSSL, as `tpm2_makecredential -T
/// none` does: a seed protected to the endorsement key (RSA-OAEP with label
/// "IDENTITY", or ECDH with KDFe), a symmetric key and an HMAC key derived
/// from it with KDFa, the credential encrypted with the EK's symmetric
/// algorithm (AES-CFB, zero IV) and an outer HMAC binding it to the
/// attestation key's name. Only the TPM that holds the EK's private key can
/// recover the credential, and its ActivateCredential refuses unless the
/// named key is loaded in that same TPM: that is the whole proof that the
/// AK is the registered machine's.
///
/// `activate_credential` is the TPM's half in software. Production never
/// calls it on the data layer; it is what simulated hosts (task 4) and the
/// tests use, and it documents the format for antikythera's helm, whose
/// secure element answers the same challenge.

#include <kythira/metal/tpm2_wire.hpp>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal::tpm2 {

/// Fills its argument with random bytes. Production uses `os_random`;
/// tests pass a seeded one.
using random_fill = std::function<void(std::span<std::uint8_t>)>;

/// OpenSSL's DRBG. Throws if it cannot produce bytes.
inline void os_random(std::span<std::uint8_t> out) {
    if (!out.empty() && RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
}

namespace detail {

struct pkey_free {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct pkey_ctx_free {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct md_ctx_free {
    void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct cipher_ctx_free {
    void operator()(EVP_CIPHER_CTX* p) const noexcept { EVP_CIPHER_CTX_free(p); }
};
struct param_bld_free {
    void operator()(OSSL_PARAM_BLD* p) const noexcept { OSSL_PARAM_BLD_free(p); }
};
struct param_free {
    void operator()(OSSL_PARAM* p) const noexcept { OSSL_PARAM_free(p); }
};
struct bn_free {
    void operator()(BIGNUM* p) const noexcept { BN_free(p); }
};

}  // namespace detail

using pkey_ptr = std::unique_ptr<EVP_PKEY, detail::pkey_free>;

/// The OpenSSL digest for a TPM hash algorithm; `nullptr` for one
/// enrollment does not accept (SHA-1 among them).
[[nodiscard]] inline auto evp_md(std::uint16_t hash) noexcept -> const EVP_MD* {
    switch (hash) {
        case alg::sha256:
            return EVP_sha256();
        case alg::sha384:
            return EVP_sha384();
        case alg::sha512:
            return EVP_sha512();
        default:
            return nullptr;
    }
}

/// `hash(data)`. Throws `std::invalid_argument` for an unsupported hash.
[[nodiscard]] inline auto digest(std::uint16_t hash, byte_view data) -> bytes {
    const EVP_MD* md = evp_md(hash);
    if (md == nullptr) {
        throw std::invalid_argument("unsupported TPM hash algorithm " + std::to_string(hash));
    }
    bytes out(static_cast<std::size_t>(EVP_MD_get_size(md)));
    unsigned int n = 0;
    if (EVP_Digest(data.data(), data.size(), out.data(), &n, md, nullptr) != 1) {
        throw std::runtime_error("EVP_Digest failed");
    }
    out.resize(n);
    return out;
}

/// `HMAC-hash(key, data)`.
[[nodiscard]] inline auto hmac(std::uint16_t hash, byte_view key, byte_view data) -> bytes {
    const EVP_MD* md = evp_md(hash);
    if (md == nullptr) {
        throw std::invalid_argument("unsupported TPM hash algorithm " + std::to_string(hash));
    }
    bytes out(static_cast<std::size_t>(EVP_MD_get_size(md)));
    std::size_t n = out.size();
    if (EVP_Q_mac(nullptr, "HMAC", nullptr, EVP_MD_get0_name(md), nullptr, key.data(), key.size(),
                  data.data(), data.size(), out.data(), out.size(), &n) == nullptr) {
        throw std::runtime_error("HMAC failed");
    }
    out.resize(n);
    return out;
}

namespace detail {

/// A KDF label as the TPM uses it: the text followed by one zero octet.
inline auto label_bytes(std::string_view label) -> bytes {
    bytes out(label.begin(), label.end());
    if (out.empty() || out.back() != 0) {
        out.push_back(0);
    }
    return out;
}

inline void be32(bytes& out, std::uint32_t v) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>(v >> static_cast<unsigned>(shift)));
    }
}

}  // namespace detail

/// KDFa (Part 1, 11.4.10.2): SP 800-108 counter mode with HMAC.
[[nodiscard]] inline auto kdfa(std::uint16_t hash, byte_view key, std::string_view label,
                               byte_view context_u, byte_view context_v, std::uint32_t bits)
    -> bytes {
    const auto lab = detail::label_bytes(label);
    const std::size_t want = (bits + 7) / 8;
    bytes out;
    for (std::uint32_t counter = 1; out.size() < want; ++counter) {
        bytes block;
        detail::be32(block, counter);
        block.insert(block.end(), lab.begin(), lab.end());
        block.insert(block.end(), context_u.begin(), context_u.end());
        block.insert(block.end(), context_v.begin(), context_v.end());
        detail::be32(block, bits);
        const auto h = hmac(hash, key, block);
        out.insert(out.end(), h.begin(), h.end());
    }
    out.resize(want);
    return out;
}

/// KDFe (Part 1, 11.4.10.3): SP 800-56A concatenation KDF over the ECDH
/// shared secret's x coordinate.
[[nodiscard]] inline auto kdfe(std::uint16_t hash, byte_view z, std::string_view label,
                               byte_view party_u, byte_view party_v, std::uint32_t bits) -> bytes {
    const auto lab = detail::label_bytes(label);
    const std::size_t want = (bits + 7) / 8;
    bytes out;
    for (std::uint32_t counter = 1; out.size() < want; ++counter) {
        bytes block;
        detail::be32(block, counter);
        block.insert(block.end(), z.begin(), z.end());
        block.insert(block.end(), lab.begin(), lab.end());
        block.insert(block.end(), party_u.begin(), party_u.end());
        block.insert(block.end(), party_v.begin(), party_v.end());
        const auto h = digest(hash, block);
        out.insert(out.end(), h.begin(), h.end());
    }
    out.resize(want);
    return out;
}

/// The object's name: `nameAlg || H_nameAlg(TPMT_PUBLIC)`. Throws for an
/// unsupported name algorithm.
[[nodiscard]] inline auto name_of(const public_area& p) -> bytes {
    bytes out{static_cast<std::uint8_t>(p.name_alg >> 8U), static_cast<std::uint8_t>(p.name_alg)};
    const auto h = digest(p.name_alg, p.marshaled);
    out.insert(out.end(), h.begin(), h.end());
    return out;
}

/// The byte size of a coordinate on `curve_id`; 0 for an unsupported curve.
[[nodiscard]] constexpr auto curve_bytes(std::uint16_t curve_id) noexcept -> std::size_t {
    switch (curve_id) {
        case curve::nist_p256:
            return 32;
        case curve::nist_p384:
            return 48;
        default:
            return 0;
    }
}

namespace detail {

inline auto curve_group(std::uint16_t curve_id) -> const char* {
    switch (curve_id) {
        case curve::nist_p256:
            return "prime256v1";
        case curve::nist_p384:
            return "secp384r1";
        default:
            return nullptr;
    }
}

/// `v` left-padded with zeros to `n` bytes; empty if it is longer.
inline auto left_pad(const bytes& v, std::size_t n) -> bytes {
    if (v.size() > n) {
        return {};
    }
    bytes out(n - v.size(), 0);
    out.insert(out.end(), v.begin(), v.end());
    return out;
}

}  // namespace detail

/// The public key of a TPM object as an OpenSSL key, or a fault for an
/// unsupported curve, a malformed point or a short modulus.
[[nodiscard]] inline auto public_key(const public_area& p) -> decoded<pkey_ptr> {
    std::unique_ptr<OSSL_PARAM_BLD, detail::param_bld_free> bld(OSSL_PARAM_BLD_new());
    if (!bld) {
        throw std::runtime_error("OSSL_PARAM_BLD_new failed");
    }
    const char* key_type = nullptr;
    std::unique_ptr<BIGNUM, detail::bn_free> n;
    std::unique_ptr<BIGNUM, detail::bn_free> e;
    bytes point;
    if (p.type == alg::rsa) {
        if (p.rsa_modulus.size() < 256) {
            return decoded<pkey_ptr>::fail("RSA key shorter than 2048 bits");
        }
        if (p.rsa_bits != p.rsa_modulus.size() * 8) {
            return decoded<pkey_ptr>::fail("RSA keyBits does not match the modulus");
        }
        key_type = "RSA";
        n.reset(BN_bin2bn(p.rsa_modulus.data(), static_cast<int>(p.rsa_modulus.size()), nullptr));
        e.reset(BN_new());
        if (!n || !e || BN_set_word(e.get(), p.rsa_exponent == 0 ? 65537U : p.rsa_exponent) != 1) {
            throw std::runtime_error("BIGNUM allocation failed");
        }
        if (OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) != 1 ||
            OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e.get()) != 1) {
            throw std::runtime_error("OSSL_PARAM_BLD_push_BN failed");
        }
    } else if (p.type == alg::ecc) {
        const auto* group = detail::curve_group(p.curve_id);
        const auto size = curve_bytes(p.curve_id);
        if (group == nullptr) {
            return decoded<pkey_ptr>::fail("ECC curve " + std::to_string(p.curve_id) +
                                           " is not P-256 or P-384");
        }
        const auto x = detail::left_pad(p.ecc_x, size);
        const auto y = detail::left_pad(p.ecc_y, size);
        if (x.empty() || y.empty()) {
            return decoded<pkey_ptr>::fail("ECC point coordinate longer than the curve");
        }
        key_type = "EC";
        point.push_back(0x04);
        point.insert(point.end(), x.begin(), x.end());
        point.insert(point.end(), y.begin(), y.end());
        if (OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, group, 0) != 1 ||
            OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(),
                                             point.size()) != 1) {
            throw std::runtime_error("OSSL_PARAM_BLD_push failed");
        }
    } else {
        return decoded<pkey_ptr>::fail("object is neither RSA nor ECC");
    }
    std::unique_ptr<OSSL_PARAM, detail::param_free> params(OSSL_PARAM_BLD_to_param(bld.get()));
    std::unique_ptr<EVP_PKEY_CTX, detail::pkey_ctx_free> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, key_type, nullptr));
    EVP_PKEY* raw = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        return decoded<pkey_ptr>::fail("public key does not load (point not on the curve?)");
    }
    pkey_ptr key(raw);
    if (p.type == alg::ecc) {
        // fromdata does not always check the point; a public-key check does.
        std::unique_ptr<EVP_PKEY_CTX, detail::pkey_ctx_free> check(
            EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
        if (!check || EVP_PKEY_public_check(check.get()) != 1) {
            return decoded<pkey_ptr>::fail("ECC point is not on the curve");
        }
    }
    return key;
}

namespace detail {

/// DER INTEGER content for a big-endian unsigned value: leading zeros
/// dropped, one zero added if the top bit is set.
inline void der_integer(bytes& out, const bytes& v) {
    std::size_t i = 0;
    while (i + 1 < v.size() && v[i] == 0) {
        ++i;
    }
    bytes body(v.begin() + static_cast<std::ptrdiff_t>(i), v.end());
    if (body.empty()) {
        body.push_back(0);
    }
    if ((body[0] & 0x80U) != 0) {
        body.insert(body.begin(), 0);
    }
    out.push_back(0x02);
    out.push_back(static_cast<std::uint8_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
}

/// An ECDSA-Sig-Value from r and s (each at most 66 bytes, so every length
/// fits the short form).
inline auto ecdsa_der(const bytes& r, const bytes& s) -> bytes {
    bytes seq;
    der_integer(seq, r);
    der_integer(seq, s);
    bytes out{0x30, static_cast<std::uint8_t>(seq.size())};
    out.insert(out.end(), seq.begin(), seq.end());
    return out;
}

}  // namespace detail

/// Whether `sig` is a valid signature by `key` over `message`. A signature
/// with a hash the key's own scheme does not allow, an unsupported hash, or
/// an algorithm that does not fit the key is refused, never tried.
[[nodiscard]] inline auto verify_signature(const public_area& key, const signature& sig,
                                           byte_view message) -> decoded<bool> {
    const EVP_MD* md = evp_md(sig.hash);
    if (md == nullptr) {
        return decoded<bool>::fail("signature hash " + std::to_string(sig.hash) +
                                   " is not SHA-256, SHA-384 or SHA-512");
    }
    if (key.scheme != alg::null && (key.scheme != sig.sig_alg || key.scheme_hash != sig.hash)) {
        return decoded<bool>::fail("signature scheme does not match the key's scheme");
    }
    const bool rsa_sig = sig.sig_alg == alg::rsassa || sig.sig_alg == alg::rsapss;
    if ((key.type == alg::rsa) != rsa_sig ||
        (key.type == alg::ecc) != (sig.sig_alg == alg::ecdsa)) {
        return decoded<bool>::fail("signature algorithm does not fit the key type");
    }
    auto pkey = public_key(key);
    if (!pkey) {
        return decoded<bool>::fail(pkey.error());
    }
    bytes der;
    byte_view raw_sig;
    if (sig.sig_alg == alg::ecdsa) {
        const auto size = curve_bytes(key.curve_id);
        if (sig.ecdsa_r.empty() || sig.ecdsa_s.empty() || sig.ecdsa_r.size() > size ||
            sig.ecdsa_s.size() > size) {
            return decoded<bool>::fail("ECDSA r or s has the wrong length");
        }
        der = detail::ecdsa_der(sig.ecdsa_r, sig.ecdsa_s);
        raw_sig = der;
    } else {
        raw_sig = sig.rsa;
    }
    std::unique_ptr<EVP_MD_CTX, detail::md_ctx_free> ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX* pctx = nullptr;
    if (!ctx || EVP_DigestVerifyInit(ctx.get(), &pctx, md, nullptr, pkey->get()) != 1) {
        throw std::runtime_error("EVP_DigestVerifyInit failed");
    }
    if (sig.sig_alg == alg::rsapss) {
        // A TPM signs PSS with the salt as long as the digest.
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_AUTO) != 1) {
            throw std::runtime_error("PSS setup failed");
        }
    } else if (sig.sig_alg == alg::rsassa) {
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) {
            throw std::runtime_error("PKCS#1 setup failed");
        }
    }
    const int rc =
        EVP_DigestVerify(ctx.get(), raw_sig.data(), raw_sig.size(), message.data(), message.size());
    return rc == 1;
}

/// MakeCredential's output, both as the TPM's ActivateCredential takes them.
struct credential {
    bytes id_object;         ///< `TPM2B_ID_OBJECT`, size prefix included.
    bytes encrypted_secret;  ///< `TPM2B_ENCRYPTED_SECRET`, size prefix included.
};

/// Why `ek` cannot protect a credential, or empty: it must be a restricted
/// decryption key with a SHA-256 or SHA-384 name and AES-CFB as its
/// symmetric algorithm, as the TCG EK templates make it.
[[nodiscard]] inline auto credential_key_fault(const public_area& ek) -> std::string {
    if (!ek.has(attr::restricted | attr::decrypt) || ek.has(attr::sign)) {
        return "endorsement key is not a restricted decryption key";
    }
    if (ek.name_alg != alg::sha256 && ek.name_alg != alg::sha384) {
        return "endorsement key's name algorithm is not SHA-256 or SHA-384";
    }
    if (ek.symmetric.algorithm != alg::aes || ek.symmetric.mode != alg::cfb ||
        (ek.symmetric.key_bits != 128 && ek.symmetric.key_bits != 256)) {
        return "endorsement key's symmetric algorithm is not AES-128/256-CFB";
    }
    if (ek.type == alg::ecc && curve_bytes(ek.curve_id) == 0) {
        return "endorsement key's curve is not P-256 or P-384";
    }
    if (ek.type == alg::rsa && ek.rsa_modulus.size() < 256) {
        return "endorsement key is shorter than RSA 2048";
    }
    return {};
}

namespace detail {

inline auto aes_cfb(bool encrypt, byte_view key, byte_view in) -> bytes {
    const EVP_CIPHER* cipher = key.size() == 16   ? EVP_aes_128_cfb128()
                               : key.size() == 32 ? EVP_aes_256_cfb128()
                                                  : nullptr;
    if (cipher == nullptr) {
        throw std::invalid_argument("AES key must be 128 or 256 bits");
    }
    std::unique_ptr<EVP_CIPHER_CTX, cipher_ctx_free> ctx(EVP_CIPHER_CTX_new());
    const std::array<std::uint8_t, 16> iv{};
    bytes out(in.size() + 16);
    int n = 0;
    int tail = 0;
    if (!ctx ||
        EVP_CipherInit_ex(ctx.get(), cipher, nullptr, key.data(), iv.data(), encrypt ? 1 : 0) !=
            1 ||
        EVP_CipherUpdate(ctx.get(), out.data(), &n, in.data(), static_cast<int>(in.size())) != 1 ||
        EVP_CipherFinal_ex(ctx.get(), out.data() + n, &tail) != 1) {
        throw std::runtime_error("AES-CFB failed");
    }
    out.resize(static_cast<std::size_t>(n) + static_cast<std::size_t>(tail));
    return out;
}

/// RSA-OAEP with the EK's name hash and the label "IDENTITY\0".
inline auto oaep(bool encrypt, EVP_PKEY* key, std::uint16_t hash, byte_view in) -> bytes {
    std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_free> ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
    if (!ctx ||
        (encrypt ? EVP_PKEY_encrypt_init(ctx.get()) : EVP_PKEY_decrypt_init(ctx.get())) != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) != 1 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), evp_md(hash)) != 1 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), evp_md(hash)) != 1) {
        throw std::runtime_error("RSA-OAEP setup failed");
    }
    static constexpr std::string_view label{"IDENTITY\0", 9};
    // set0 takes ownership of an OPENSSL_malloc'd copy.
    auto* copy = static_cast<unsigned char*>(OPENSSL_memdup(label.data(), label.size()));
    if (copy == nullptr ||
        EVP_PKEY_CTX_set0_rsa_oaep_label(ctx.get(), copy, static_cast<int>(label.size())) != 1) {
        OPENSSL_free(copy);
        throw std::runtime_error("RSA-OAEP label failed");
    }
    std::size_t n = 0;
    const auto run = [&](unsigned char* out) {
        return encrypt ? EVP_PKEY_encrypt(ctx.get(), out, &n, in.data(), in.size())
                       : EVP_PKEY_decrypt(ctx.get(), out, &n, in.data(), in.size());
    };
    if (run(nullptr) != 1) {
        return {};
    }
    bytes out(n);
    if (run(out.data()) != 1) {
        return {};
    }
    out.resize(n);
    return out;
}

/// ECDH between `priv` and `peer`: the shared point's x coordinate.
inline auto ecdh(EVP_PKEY* priv, EVP_PKEY* peer) -> bytes {
    std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_free> ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr));
    std::size_t n = 0;
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer) != 1 ||
        EVP_PKEY_derive(ctx.get(), nullptr, &n) != 1) {
        throw std::runtime_error("ECDH setup failed");
    }
    bytes z(n);
    if (EVP_PKEY_derive(ctx.get(), z.data(), &n) != 1) {
        throw std::runtime_error("ECDH failed");
    }
    z.resize(n);
    return z;
}

/// The x and y coordinates of an EC key's public point, each padded to the
/// curve size.
inline auto ec_point(EVP_PKEY* key, std::size_t size) -> std::pair<bytes, bytes> {
    bytes point(1 + 2 * size);
    std::size_t n = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size(),
                                        &n) != 1 ||
        n != point.size() || point[0] != 0x04) {
        throw std::runtime_error("cannot read the EC public point");
    }
    return {bytes(point.begin() + 1, point.begin() + 1 + static_cast<std::ptrdiff_t>(size)),
            bytes(point.begin() + 1 + static_cast<std::ptrdiff_t>(size), point.end())};
}

/// The symmetric and HMAC halves of credential protection (Part 1, 24.4
/// and 24.5), shared by both directions.
struct protection_keys {
    bytes sym;
    bytes hmac;
};

inline auto protection(const public_area& ek, byte_view seed, byte_view object_name)
    -> protection_keys {
    return {kdfa(ek.name_alg, seed, "STORAGE", object_name, {}, ek.symmetric.key_bits),
            kdfa(ek.name_alg, seed, "INTEGRITY", {}, {},
                 static_cast<std::uint32_t>(digest_size(ek.name_alg) * 8))};
}

}  // namespace detail

/// The largest credential MakeCredential protects: a `TPM2B_DIGEST` the size
/// of the EK's name digest.
[[nodiscard]] constexpr auto max_credential(const public_area& ek) noexcept -> std::size_t {
    return digest_size(ek.name_alg);
}

/// MakeCredential: protects `secret` to `ek` for the object named
/// `object_name` (the attestation key's name). Faults for an EK that cannot
/// protect a credential, a malformed name or an oversized secret.
[[nodiscard]] inline auto make_credential(const public_area& ek, byte_view object_name,
                                          byte_view secret, const random_fill& random = os_random)
    -> decoded<credential> {
    if (auto why = credential_key_fault(ek); !why.empty()) {
        return decoded<credential>::fail(why);
    }
    if (secret.empty() || secret.size() > max_credential(ek)) {
        return decoded<credential>::fail("credential is empty or longer than the EK's digest");
    }
    if (object_name.size() < 2 ||
        object_name.size() !=
            2 + digest_size(static_cast<std::uint16_t>((object_name[0] << 8U) | object_name[1]))) {
        return decoded<credential>::fail("object name is not a hash algorithm and its digest");
    }
    auto ek_key = public_key(ek);
    if (!ek_key) {
        return decoded<credential>::fail(ek_key.error());
    }
    const auto seed_bits = static_cast<std::uint32_t>(digest_size(ek.name_alg) * 8);
    bytes seed;
    writer encrypted;
    if (ek.type == alg::rsa) {
        seed.resize(seed_bits / 8);
        random(seed);
        const auto ct = detail::oaep(true, ek_key->get(), ek.name_alg, seed);
        if (ct.empty()) {
            return decoded<credential>::fail("RSA-OAEP of the seed failed");
        }
        encrypted.tpm2b(ct);
    } else {
        const auto size = curve_bytes(ek.curve_id);
        // The ephemeral key comes from OpenSSL's DRBG; `random` feeds only
        // the RSA seed. A test cannot replay an ECC credential byte for
        // byte, only round-trip it.
        pkey_ptr eph(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", detail::curve_group(ek.curve_id)));
        if (!eph) {
            throw std::runtime_error("ephemeral EC key generation failed");
        }
        const auto z = detail::left_pad(detail::ecdh(eph.get(), ek_key->get()), size);
        auto [ex, ey] = detail::ec_point(eph.get(), size);
        seed = kdfe(ek.name_alg, z, "IDENTITY", ex, detail::left_pad(ek.ecc_x, size), seed_bits);
        writer point;
        point.tpm2b(ex);
        point.tpm2b(ey);
        encrypted.tpm2b(point.view());
    }
    const auto keys = detail::protection(ek, seed, object_name);
    writer plain;
    plain.tpm2b(secret);
    const auto enc_identity = detail::aes_cfb(true, keys.sym, plain.view());
    bytes mac_input = enc_identity;
    mac_input.insert(mac_input.end(), object_name.begin(), object_name.end());
    const auto outer = hmac(ek.name_alg, keys.hmac, mac_input);
    writer id;
    id.tpm2b(outer);
    id.raw(enc_identity);
    writer id_object;
    id_object.tpm2b(id.view());
    OPENSSL_cleanse(seed.data(), seed.size());
    return credential{std::move(id_object).take(), std::move(encrypted).take()};
}

/// ActivateCredential in software: what the TPM holding `ek_private` does.
/// Faults on any integrity or format failure, never returning a guess.
[[nodiscard]] inline auto activate_credential(EVP_PKEY* ek_private, const public_area& ek,
                                              byte_view object_name, byte_view id_object,
                                              byte_view encrypted_secret) -> decoded<bytes> {
    if (auto why = credential_key_fault(ek); !why.empty()) {
        return decoded<bytes>::fail(why);
    }
    reader secret_reader(encrypted_secret);
    const auto secret_body = secret_reader.tpm2b();
    if (!secret_reader.at_end()) {
        return decoded<bytes>::fail("TPM2B_ENCRYPTED_SECRET is malformed");
    }
    const auto seed_bits = static_cast<std::uint32_t>(digest_size(ek.name_alg) * 8);
    bytes seed;
    if (ek.type == alg::rsa) {
        seed = detail::oaep(false, ek_private, ek.name_alg, secret_body);
        if (seed.size() != seed_bits / 8) {
            return decoded<bytes>::fail("seed does not decrypt");
        }
    } else {
        const auto size = curve_bytes(ek.curve_id);
        reader point(secret_body);
        public_area eph;
        eph.type = alg::ecc;
        eph.curve_id = ek.curve_id;
        eph.ecc_x = point.tpm2b();
        eph.ecc_y = point.tpm2b();
        if (!point.at_end()) {
            return decoded<bytes>::fail("ephemeral point is malformed");
        }
        auto eph_key = public_key(eph);
        if (!eph_key) {
            return decoded<bytes>::fail(eph_key.error());
        }
        const auto z = detail::left_pad(detail::ecdh(ek_private, eph_key->get()), size);
        seed = kdfe(ek.name_alg, z, "IDENTITY", detail::left_pad(eph.ecc_x, size),
                    detail::left_pad(ek.ecc_x, size), seed_bits);
    }
    reader id(id_object);
    const auto body = id.tpm2b();
    if (!id.at_end()) {
        return decoded<bytes>::fail("TPM2B_ID_OBJECT is malformed");
    }
    reader inner(body);
    const auto outer = inner.tpm2b();
    if (inner.failed()) {
        return decoded<bytes>::fail("TPM2B_ID_OBJECT has no integrity digest");
    }
    const bytes enc_identity(body.begin() + static_cast<std::ptrdiff_t>(inner.position()),
                             body.end());
    const auto keys = detail::protection(ek, seed, object_name);
    bytes mac_input = enc_identity;
    mac_input.insert(mac_input.end(), object_name.begin(), object_name.end());
    const auto expect = hmac(ek.name_alg, keys.hmac, mac_input);
    if (outer.size() != expect.size() ||
        CRYPTO_memcmp(outer.data(), expect.data(), expect.size()) != 0) {
        return decoded<bytes>::fail("credential integrity check failed");
    }
    const auto plain = detail::aes_cfb(false, keys.sym, enc_identity);
    reader cred(plain);
    auto out = cred.tpm2b();
    if (!cred.at_end()) {
        return decoded<bytes>::fail("credential is malformed");
    }
    return out;
}

}  // namespace kythira::metal::tpm2
