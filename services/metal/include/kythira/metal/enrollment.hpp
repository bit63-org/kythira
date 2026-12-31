// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file enrollment.hpp
/// @brief TPM enrollment and renewal, and enrollment windows for hosts
///        without a TPM (.kiro/specs/metal-host-lifecycle/ task 8,
///        Requirements 6.1-6.6 and 9.1-9.2).
///
/// Enrollment is two calls, each answered by the data layer:
///
/// 1. **Begin.** The host sends its endorsement key (EK) and a fresh
///    attestation key (AK), both as `TPM2B_PUBLIC`. The EK's hash must be
///    the one the operator registered. The data layer draws a 32-byte
///    credential and a 32-byte nonce, protects the credential to the EK
///    for the AK's name (MakeCredential), and returns the credential blob,
///    the nonce and the PCRs to quote. It commits a `tpm_session` holding
///    the SHA-256 of the credential, never the credential itself, so the
///    Raft log holds nothing a reader could answer the challenge with.
/// 2. **Finish.** The host returns the credential it recovered with
///    ActivateCredential (proving the AK lives in the registered TPM), a
///    quote over the selected PCRs with the nonce, the PCR values, a TLS
///    key created in the TPM, the AK's certify of that key, and a CSR
///    signed by that key. Every check must pass; then the CA
///    issues a certificate naming the host (`enrollment_issuer.hpp`).
///
/// Renewal (Requirement 6.4) is the same finish without the credential,
/// against the AK recorded at enrollment, over the host's mTLS connection.
///
/// Expected PCRs (design "Enrollment"): PCR 11 for each image, recorded
/// when the image is published (`systemd-measure` for a UKI); PCR 15 for
/// the measured provisioning file the boot layer served (hull's init and
/// the Kythira host image extend it once with the file's SHA-256 before
/// reading it); PCRs 0, 2 and 7, which depend on firmware, learned at the
/// host's first attested boot and pinned from then on. A change to a
/// pinned PCR at renewal is a firmware or Secure Boot change the registry
/// did not make (Requirement 9.2): renewal is refused and the caller
/// cordons the host.
///
/// Only the SHA-256 PCR bank is accepted: every TPM 2.0 the fleet meets has
/// it, and one bank keeps one expected value per PCR.
///
/// **Service VMs** (task 19b, Requirement 17.5). An S3 service VM enrolls
/// with the same two calls, naming its service. Its virtual TPM is hull's
/// proxy to the host's TPM (antikythera helm-kvm-guests Requirement 7), so
/// the EK is the host's and the quote covers the host's PCRs: the pinned
/// firmware PCRs (the host enrolled first, so nothing is pinned here), PCR
/// 11 for hull, PCR 13 for the images systemd-stub measured beside it (the
/// helm guest image and the service VM image), and PCR 15 for the host's
/// provisioning file (`service_vm_policy`). The AK is the VM's own, made
/// under its own primary key, so a renewal is the VM's alone. The CSR must
/// be `CN=kythira-metal-host-<id>-service-<service>` and the certificate
/// names the host and the service (`enrollment_issuer.hpp`), never the
/// host alone. The PCRs cannot tell the host from its service VM, so what
/// keeps a service VM from enrolling as the host is order: the data layer
/// begins a host's enrollment only while the host is `booting` or
/// `enrolling`, before hull starts service VMs, and a service VM's only once
/// the host has enrolled and its layout names that service
/// (`service_vm_enrollment.hpp`).

#include <kythira/metal/tpm2_crypto.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

using tpm2::byte_view;
using tpm2::bytes;
using clock_type = std::chrono::system_clock;

/// How a host runs its role (requirements glossary). An `antikythera`
/// host enrolls only with a TPM (Requirement 6.3).
enum class host_kind : std::uint8_t {
    linux_host = 1,   ///< the Kythira host image running a node binary
    antikythera = 2,  ///< helm and hull; helm's secure element enrolls
};

/// How a host proved itself at enrollment (Requirement 6.2).
enum class trust : std::uint8_t {
    none = 0,
    tpm = 1,     ///< credential activation and a quote
    window = 2,  ///< an operator-opened, one-use enrollment window
    /// An antikythera host whose helm runs in KVM guests on the host
    /// itself (task 21, Requirement 6.7): a quote by the host's TPM
    /// through hull's proxy, the host inside helm's trusted base ...
    hosted_tpm = 3,
    /// ... or, with helm's keys in software, a window enrollment.
    hosted_software = 4,
};

/// The PCRs firmware measures that enrollment pins at the first attested
/// boot: platform firmware (0), option ROMs (2), Secure Boot policy (7).
inline constexpr std::array<unsigned, 3> firmware_pcrs = {0, 2, 7};
/// The PCR systemd-stub measures a UKI's sections into.
inline constexpr unsigned image_pcr = 11;
/// The PCR the image's init extends with the provisioning file's digest
/// (antikythera hull `measured_boot.hpp` provisioning_pcr).
inline constexpr unsigned provisioning_pcr = 15;
/// The PCR systemd-stub measures a UKI's extra files into: on an
/// antikythera host the helm guest image and the service VM image
/// (antikythera helm-kvm-guests design, "Host boot").
inline constexpr unsigned extra_files_pcr = 13;
/// The highest PCR index a TPM 2.0 PC client has.
inline constexpr unsigned max_pcr = 23;
/// Credential and nonce sizes: one SHA-256 digest each.
inline constexpr std::size_t challenge_bytes = 32;
/// How long a begun enrollment or renewal stays answerable.
inline constexpr std::chrono::minutes session_lifetime{10};

/// SHA-256 of the EK's `TPMT_PUBLIC`: the identity the operator registers
/// (Requirement 1.1) and the discovery report carries. It is the EK's name
/// digest whenever the EK's name algorithm is SHA-256, as the TCG default
/// templates make it.
[[nodiscard]] inline auto ek_hash(const tpm2::public_area& ek) -> bytes {
    return tpm2::digest(tpm2::alg::sha256, ek.marshaled);
}

/// `SHA-256(pcr || measurement)`: one PCR extend.
[[nodiscard]] inline auto extend_pcr(byte_view pcr, byte_view measurement) -> bytes {
    bytes in(pcr.begin(), pcr.end());
    in.insert(in.end(), measurement.begin(), measurement.end());
    return tpm2::digest(tpm2::alg::sha256, in);
}

/// The PCR value after extending a reset (all-zero) PCR with each digest in
/// turn.
[[nodiscard]] inline auto measured_value(const std::vector<bytes>& measurements) -> bytes {
    bytes pcr(32, 0);
    for (const auto& m : measurements) {
        pcr = extend_pcr(pcr, m);
    }
    return pcr;
}

/// The expected PCR 15 for a served provisioning file: one extend of a reset
/// PCR with the file's SHA-256.
[[nodiscard]] inline auto provisioning_pcr_value(byte_view provisioning_file) -> bytes {
    return measured_value({tpm2::digest(tpm2::alg::sha256, provisioning_file)});
}

/// What the PCRs of one boot must hold.
struct pcr_policy {
    /// Exact values from the image record (PCR 11 for a UKI; helm images
    /// may add their own).
    std::map<unsigned, bytes> image;
    /// Firmware PCRs pinned at the first attested boot, from the host
    /// record.
    std::map<unsigned, bytes> pinned;
    /// Which PCRs to pin when not yet pinned.
    std::vector<unsigned> pin_on_first_boot{firmware_pcrs.begin(), firmware_pcrs.end()};
    /// The value PCR 15 must hold: `provisioning_pcr_value` of the file the
    /// boot layer served. Empty for a host booted without one (helm).
    std::optional<bytes> provisioning;
    /// PCR 15 is quoted and taken as the host measured it (task 16): an
    /// antikythera host whose helm quotes with the host's TPM, where PCR
    /// 15 is the AKPV frame hull-init measured, with a boot epoch and
    /// sequence floor metal cannot predict. The quoted value is recorded
    /// for the host's current boot, and its service VMs are held to it.
    bool attest_provisioning = false;

    /// Every PCR the quote must cover, ascending.
    [[nodiscard]] auto selection() const -> std::vector<unsigned> {
        std::set<unsigned> s;
        for (const auto& [pcr, _] : image) {
            s.insert(pcr);
        }
        for (const auto& [pcr, _] : pinned) {
            s.insert(pcr);
        }
        s.insert(pin_on_first_boot.begin(), pin_on_first_boot.end());
        if (provisioning || attest_provisioning) {
            s.insert(provisioning_pcr);
        }
        return {s.begin(), s.end()};
    }

    /// Why the policy cannot be used, or empty.
    [[nodiscard]] auto fault() const -> std::string {
        const auto bad_value = [](const auto& m) {
            return std::ranges::any_of(
                m, [](const auto& kv) { return kv.first > max_pcr || kv.second.size() != 32; });
        };
        if (bad_value(image) || bad_value(pinned)) {
            return "PCR policy has an index above 23 or a value that is not a SHA-256 digest";
        }
        if (std::ranges::any_of(pin_on_first_boot, [](unsigned p) { return p > max_pcr; })) {
            return "PCR policy pins an index above 23";
        }
        if (provisioning && provisioning->size() != 32) {
            return "PCR policy's provisioning value is not a SHA-256 digest";
        }
        if (provisioning && image.contains(provisioning_pcr)) {
            return "PCR policy expects PCR 15 from both the image and the provisioning file";
        }
        if (attest_provisioning && (provisioning || image.contains(provisioning_pcr) ||
                                    pinned.contains(provisioning_pcr))) {
            return "PCR policy both expects PCR 15 and takes it as the host measured it";
        }
        if (selection().empty()) {
            return "PCR policy selects no PCR";
        }
        return {};
    }
};

/// One PCR whose reported value differs from what the policy expects
/// (Requirement 6.6 records these).
struct pcr_mismatch {
    unsigned pcr = 0;
    bytes expected;
    bytes reported;
    friend auto operator==(const pcr_mismatch&, const pcr_mismatch&) -> bool = default;
};

/// Why `ak` cannot be an attestation key, or empty: it must be created in
/// this TPM and stay there (fixedTPM, fixedParent, sensitiveDataOrigin), and
/// be a restricted signing key, so it signs only TPM-made attestations.
[[nodiscard]] inline auto attestation_key_fault(const tpm2::public_area& ak) -> std::string {
    namespace a = tpm2::attr;
    if (!ak.has(a::fixed_tpm | a::fixed_parent | a::sensitive_data_origin)) {
        return "attestation key is not fixed to its TPM (fixedTPM, fixedParent, "
               "sensitiveDataOrigin)";
    }
    if (!ak.has(a::restricted | a::sign) || ak.has(a::decrypt)) {
        return "attestation key is not a restricted signing key";
    }
    if (ak.name_alg != tpm2::alg::sha256 && ak.name_alg != tpm2::alg::sha384) {
        return "attestation key's name algorithm is not SHA-256 or SHA-384";
    }
    if (tpm2::evp_md(ak.scheme_hash) == nullptr) {
        return "attestation key's signing hash is not SHA-256, SHA-384 or SHA-512";
    }
    if (ak.type == tpm2::alg::ecc &&
        (ak.scheme != tpm2::alg::ecdsa || tpm2::curve_bytes(ak.curve_id) == 0)) {
        return "ECC attestation key is not ECDSA on P-256 or P-384";
    }
    if (ak.type == tpm2::alg::rsa &&
        ((ak.scheme != tpm2::alg::rsassa && ak.scheme != tpm2::alg::rsapss) ||
         ak.rsa_modulus.size() < 256)) {
        return "RSA attestation key is not RSASSA or RSAPSS with at least 2048 bits";
    }
    return {};
}

/// Why `key` cannot be a host's TLS key, or empty: generated in the TPM and
/// never leaving it (Requirement 6.5), and an unrestricted signing key so it
/// can sign a TLS handshake.
[[nodiscard]] inline auto tls_key_fault(const tpm2::public_area& key) -> std::string {
    namespace a = tpm2::attr;
    if (!key.has(a::fixed_tpm | a::fixed_parent | a::sensitive_data_origin)) {
        return "TLS key was not generated in the TPM or can leave it (fixedTPM, fixedParent, "
               "sensitiveDataOrigin)";
    }
    if (!key.has(a::sign) || key.has(a::restricted) || key.has(a::decrypt)) {
        return "TLS key is not an unrestricted signing-only key";
    }
    if (key.type == tpm2::alg::ecc && tpm2::curve_bytes(key.curve_id) == 0) {
        return "TLS key's curve is not P-256 or P-384";
    }
    if (key.type == tpm2::alg::rsa && key.rsa_modulus.size() < 256) {
        return "TLS key is shorter than RSA 2048";
    }
    return {};
}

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

/// `TPM2B_PUBLIC` of a public area.
[[nodiscard]] inline auto tpm2b_public(const tpm2::public_area& p) -> tpm2::bytes {
    tpm2::writer w;
    w.tpm2b(p.marshaled);
    return std::move(w).take();
}

namespace detail {

struct x509_name_free {
    void operator()(X509_NAME* p) const noexcept { X509_NAME_free(p); }
};
struct x509_req_free {
    void operator()(X509_REQ* p) const noexcept { X509_REQ_free(p); }
};
struct bio_free {
    void operator()(BIO* p) const noexcept { BIO_free(p); }
};

inline auto equal_ct(byte_view a, byte_view b) -> bool {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

/// DER SubjectPublicKeyInfo of a key.
inline auto spki_der(EVP_PKEY* key) -> bytes {
    const int n = i2d_PUBKEY(key, nullptr);
    if (n <= 0) {
        return {};
    }
    bytes out(static_cast<std::size_t>(n));
    unsigned char* p = out.data();
    if (i2d_PUBKEY(key, &p) != n) {
        return {};
    }
    return out;
}

}  // namespace detail

/// The largest CSR accepted, PEM. A real one is under 2 KiB.
inline constexpr std::size_t max_csr_pem = 16 * 1024;

/// A CSR that passed `check_csr`: its key as SubjectPublicKeyInfo DER.
struct checked_csr {
    std::string pem;
    bytes spki;
};

/// Checks a host's CSR: PEM, at most `max_csr_pem`, one request and nothing
/// after it, a valid self-signature, the subject exactly `CN=expected_cn`
/// (the CA copies the CSR's subject, so a host never chooses its own name),
/// and a P-256, P-384 or RSA-2048+ key. Requested extensions are ignored:
/// the CA sets every extension itself.
[[nodiscard]] inline auto check_csr(std::string_view pem, std::string_view expected_cn)
    -> tpm2::decoded<checked_csr> {
    using result = tpm2::decoded<checked_csr>;
    if (pem.size() > max_csr_pem) {
        return result::fail("CSR is larger than 16 KiB");
    }
    std::unique_ptr<BIO, detail::bio_free> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        throw std::runtime_error("BIO_new_mem_buf failed");
    }
    std::unique_ptr<X509_REQ, detail::x509_req_free> req(
        PEM_read_bio_X509_REQ(bio.get(), nullptr, nullptr, nullptr));
    if (!req) {
        return result::fail("CSR does not parse as a PEM certificate request");
    }
    // Nothing but whitespace may follow the request.
    std::array<char, 64> rest{};
    for (int n = 0; (n = BIO_read(bio.get(), rest.data(), static_cast<int>(rest.size()))) > 0;) {
        for (int i = 0; i < n; ++i) {
            const char c = rest[static_cast<std::size_t>(i)];
            if (c != '\n' && c != '\r' && c != ' ' && c != '\t') {
                return result::fail("CSR is followed by more data");
            }
        }
    }
    tpm2::pkey_ptr key(X509_REQ_get_pubkey(req.get()));
    if (!key) {
        return result::fail("CSR has no readable public key");
    }
    if (X509_REQ_verify(req.get(), key.get()) != 1) {
        return result::fail("CSR self-signature does not verify");
    }
    const int type = EVP_PKEY_get_base_id(key.get());
    if (type == EVP_PKEY_EC) {
        std::array<char, 32> group{};
        std::size_t len = 0;
        if (EVP_PKEY_get_utf8_string_param(key.get(), "group", group.data(), group.size(), &len) !=
                1 ||
            (std::string_view(group.data(), len) != "prime256v1" &&
             std::string_view(group.data(), len) != "secp384r1")) {
            return result::fail("CSR key's curve is not P-256 or P-384");
        }
    } else if (type == EVP_PKEY_RSA) {
        if (EVP_PKEY_get_bits(key.get()) < 2048) {
            return result::fail("CSR key is shorter than RSA 2048");
        }
    } else {
        return result::fail("CSR key is neither EC nor RSA");
    }
    const X509_NAME* subject = X509_REQ_get_subject_name(req.get());
    if (X509_NAME_entry_count(subject) != 1) {
        return result::fail("CSR subject must be exactly CN=" + std::string(expected_cn));
    }
    const X509_NAME_ENTRY* entry = X509_NAME_get_entry(subject, 0);
    if (OBJ_obj2nid(X509_NAME_ENTRY_get_object(entry)) != NID_commonName) {
        return result::fail("CSR subject must be exactly CN=" + std::string(expected_cn));
    }
    unsigned char* utf8 = nullptr;
    const int n = ASN1_STRING_to_UTF8(&utf8, X509_NAME_ENTRY_get_data(entry));
    const bool cn_ok = n >= 0 && std::string_view(reinterpret_cast<const char*>(utf8),
                                                  static_cast<std::size_t>(n)) == expected_cn;
    OPENSSL_free(utf8);
    if (!cn_ok) {
        return result::fail("CSR subject must be exactly CN=" + std::string(expected_cn));
    }
    auto spki = detail::spki_der(key.get());
    if (spki.empty()) {
        throw std::runtime_error("i2d_PUBKEY failed");
    }
    return checked_csr{std::string(pem), std::move(spki)};
}

/// SHA-256 of a CSR key's SubjectPublicKeyInfo, lower-case hex: the
/// fingerprint a host without a TPM shows on its console and the operator
/// confirms (Requirement 6.2).
[[nodiscard]] inline auto key_fingerprint(byte_view spki) -> std::string {
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    for (const auto b : tpm2::digest(tpm2::alg::sha256, spki)) {
        out.push_back(hex[b >> 4U]);
        out.push_back(hex[b & 0x0FU]);
    }
    return out;
}

/// What a quote check found.
struct quote_result {
    /// Empty when the quote is genuine and every PCR is as expected.
    std::string failure;
    /// PCRs whose values differ from the policy; non-empty only when the
    /// quote itself is genuine (the values are then the host's real
    /// measurements, worth recording).
    std::vector<pcr_mismatch> mismatches;
    /// Every selected PCR's reported value, from a genuine quote.
    std::map<unsigned, bytes> measurements;
    /// Firmware PCRs seen for the first time, to pin in the host record.
    std::map<unsigned, bytes> newly_pinned;
    /// PCR 15 as quoted, when the policy takes it as the host measured it
    /// (`attest_provisioning`); empty otherwise.
    bytes attested_provisioning;
    tpm2::clock_info clock;
    std::uint64_t firmware_version = 0;

    [[nodiscard]] auto ok() const noexcept -> bool { return failure.empty(); }
};

/// Checks a quote: signed by `ak`, over exactly the policy's selection in
/// the SHA-256 bank, with `nonce`, and with `pcr_values` (the values the
/// host reports) hashing to the quoted digest; then compares each value
/// with the policy.
[[nodiscard]] inline auto check_quote(const tpm2::public_area& ak, byte_view attest_bytes,
                                      byte_view signature_bytes, byte_view nonce,
                                      const std::map<unsigned, bytes>& pcr_values,
                                      const pcr_policy& policy) -> quote_result {
    quote_result out;
    if (auto why = policy.fault(); !why.empty()) {
        out.failure = why;
        return out;
    }
    auto attest = tpm2::parse_attest(attest_bytes);
    if (!attest) {
        out.failure = "quote: " + attest.error();
        return out;
    }
    auto sig = tpm2::parse_signature(signature_bytes);
    if (!sig) {
        out.failure = "quote: " + sig.error();
        return out;
    }
    if (attest->type != tpm2::st::attest_quote) {
        out.failure = "quote: attestation is not a quote";
        return out;
    }
    auto valid = tpm2::verify_signature(ak, *sig, attest->marshaled);
    if (!valid || !*valid) {
        out.failure = "quote: signature does not verify against the attestation key" +
                      (valid ? std::string() : " (" + valid.error() + ")");
        return out;
    }
    if (!detail::equal_ct(attest->extra_data, nonce)) {
        out.failure = "quote: nonce does not match (replayed or stale quote)";
        return out;
    }
    const auto want = policy.selection();
    if (attest->selection.size() != 1 || attest->selection[0].hash != tpm2::alg::sha256 ||
        attest->selection[0].pcrs != want) {
        out.failure = "quote: does not cover exactly the requested PCRs in the SHA-256 bank";
        return out;
    }
    if (pcr_values.size() != want.size() || !std::ranges::all_of(want, [&](unsigned p) {
            const auto it = pcr_values.find(p);
            return it != pcr_values.end() && it->second.size() == 32;
        })) {
        out.failure = "quote: reported PCR values do not match the selection";
        return out;
    }
    bytes concat;
    for (const auto p : want) {
        const auto& v = pcr_values.at(p);
        concat.insert(concat.end(), v.begin(), v.end());
    }
    // The quote's digest uses the signing scheme's hash.
    if (!detail::equal_ct(tpm2::digest(sig->hash, concat), attest->pcr_digest)) {
        out.failure = "quote: reported PCR values do not hash to the quoted digest";
        return out;
    }
    out.measurements = pcr_values;
    out.clock = attest->clock;
    out.firmware_version = attest->firmware_version;
    const auto expect = [&](unsigned pcr, const bytes& value) {
        const auto& got = pcr_values.at(pcr);
        if (!detail::equal_ct(got, value)) {
            out.mismatches.push_back({pcr, value, got});
        }
    };
    for (const auto& [pcr, value] : policy.image) {
        expect(pcr, value);
    }
    for (const auto& [pcr, value] : policy.pinned) {
        expect(pcr, value);
    }
    if (policy.provisioning) {
        expect(provisioning_pcr, *policy.provisioning);
    }
    for (const auto pcr : policy.pin_on_first_boot) {
        if (!policy.pinned.contains(pcr) && !policy.image.contains(pcr)) {
            out.newly_pinned.emplace(pcr, pcr_values.at(pcr));
        }
    }
    if (policy.attest_provisioning) {
        out.attested_provisioning = pcr_values.at(provisioning_pcr);
    }
    std::ranges::sort(out.mismatches, {}, &pcr_mismatch::pcr);
    if (!out.mismatches.empty()) {
        out.failure = "quote: " + std::to_string(out.mismatches.size()) +
                      " PCR(s) differ from the expected measurements";
        out.newly_pinned.clear();
        out.attested_provisioning.clear();
    }
    return out;
}

/// Checks the AK's certify of the TLS key and that the CSR holds that key.
/// Returns the reason it fails, or empty.
///
/// The certify carries no nonce: freshness comes from the quote, and a
/// certify is only accepted from the AK this session proved is in the
/// registered TPM, so an old certify by the same AK names a key in that
/// same TPM. That lets a renewal keep its key, and a TLS key made once at
/// first boot be certified once.
[[nodiscard]] inline auto check_key_binding(const tpm2::public_area& ak,
                                            const tpm2::public_area& tls_key,
                                            byte_view certify_attest, byte_view certify_signature,
                                            const checked_csr& csr) -> std::string {
    if (auto why = tls_key_fault(tls_key); !why.empty()) {
        return why;
    }
    auto attest = tpm2::parse_attest(certify_attest);
    if (!attest) {
        return "certify: " + attest.error();
    }
    auto sig = tpm2::parse_signature(certify_signature);
    if (!sig) {
        return "certify: " + sig.error();
    }
    if (attest->type != tpm2::st::attest_certify) {
        return "certify: attestation is not a certify";
    }
    auto valid = tpm2::verify_signature(ak, *sig, attest->marshaled);
    if (!valid || !*valid) {
        return "certify: signature does not verify against the attestation key";
    }
    if (tpm2::digest_size(tls_key.name_alg) == 0 || tpm2::evp_md(tls_key.name_alg) == nullptr) {
        return "TLS key's name algorithm is not SHA-256, SHA-384 or SHA-512";
    }
    if (!detail::equal_ct(attest->certified_name, tpm2::name_of(tls_key))) {
        return "certify: certifies another key than the TLS key sent";
    }
    auto pkey = tpm2::public_key(tls_key);
    if (!pkey) {
        return "TLS key: " + pkey.error();
    }
    if (!detail::equal_ct(detail::spki_der(pkey->get()), csr.spki)) {
        return "CSR key is not the certified TLS key";
    }
    return {};
}

/// The host as the registry knows it, for enrollment.
struct registered_host {
    std::uint64_t host_id = 0;
    host_kind kind = host_kind::linux_host;
    /// `ek_hash` of the registered EK; empty for a host without a TPM.
    bytes ek_hash;
};

/// What begin returns to the host.
struct tpm_challenge {
    bytes id_object;         ///< `TPM2B_ID_OBJECT`; empty for a renewal.
    bytes encrypted_secret;  ///< `TPM2B_ENCRYPTED_SECRET`; empty for a renewal.
    bytes nonce;
    std::vector<unsigned> pcrs;  ///< SHA-256 bank selection to quote.
    /// The host a begin that named none was found to be, by its EK
    /// (antikythera helm on a shared release image, which learns its
    /// server ID here); 0 when the begin named its host.
    std::uint64_t host_id = 0;
};

/// What the data layer commits between begin and finish.
struct tpm_session {
    std::uint64_t host_id = 0;
    bytes ek_public;  ///< `TPM2B_PUBLIC`; empty for a renewal.
    bytes ak_public;  ///< `TPM2B_PUBLIC`.
    /// SHA-256 of the credential; empty for a renewal.
    bytes credential_digest;
    bytes nonce;
    std::vector<unsigned> pcrs;
    clock_type::time_point expires;
    bool renewal = false;
    /// The service VM enrolling (`s3_storage`); empty for the host itself.
    std::string service;
};

/// What the host sends to finish.
struct tpm_evidence {
    bytes credential;  ///< ActivateCredential's output; empty for a renewal.
    bytes quote_attest;
    bytes quote_signature;
    std::map<unsigned, bytes> pcr_values;
    bytes key_public;  ///< the TLS key, `TPM2B_PUBLIC`.
    bytes certify_attest;
    bytes certify_signature;
    std::string csr_pem;
};

/// The outcome of a finish. On acceptance the caller asks the CA to sign
/// `csr_pem`, records `ak_public`, pins `newly_pinned` and moves the host
/// on. On refusal with `mismatches` (a genuine quote of an unexpected
/// boot) the host goes to `failed` with them recorded (Requirement 6.6),
/// or, at renewal, is cordoned (Requirement 9.2). Nothing is issued.
struct enrollment_verdict {
    std::string failure;
    std::vector<pcr_mismatch> mismatches;
    std::map<unsigned, bytes> measurements;
    std::map<unsigned, bytes> newly_pinned;
    /// PCR 15 as the host quoted it, to record for its current boot
    /// (`pcr_policy::attest_provisioning`); empty otherwise.
    bytes attested_provisioning;
    tpm2::clock_info clock;
    std::string csr_pem;
    bytes ak_public;
    bytes key_public;
    trust trust_level = trust::none;

    [[nodiscard]] auto accepted() const noexcept -> bool { return failure.empty(); }
};

/// The common name a host's CSR must carry.
[[nodiscard]] inline auto host_common_name(std::uint64_t host_id) -> std::string {
    return "kythira-metal-host-" + std::to_string(host_id);
}

/// The services whose service VM enrolls here (Requirement 17.5): S3. A
/// khold service VM enrolls through `ak-khold`'s `cert_request`.
[[nodiscard]] inline auto enrolls_here(std::string_view service) -> bool {
    return service == "s3_storage";
}

/// The common name a service VM's CSR must carry: never a host's, whose
/// name ends in digits.
[[nodiscard]] inline auto service_common_name(std::uint64_t host_id, std::string_view service)
    -> std::string {
    return host_common_name(host_id) + "-service-" + std::string(service);
}

/// The common name a session's CSR must carry.
[[nodiscard]] inline auto session_common_name(const tpm_session& s) -> std::string {
    return s.service.empty() ? host_common_name(s.host_id)
                             : service_common_name(s.host_id, s.service);
}

/// A service VM's policy from its host's (Requirement 17.5): the host's
/// pinned firmware PCRs, image PCR 11 and provisioning PCR 15, plus PCR 13
/// for the extra files measured beside hull (`extra_files_pcr`). Faults
/// when the host has not pinned its firmware PCRs yet (it enrolls first),
/// or `pcr13` is not a SHA-256 digest.
[[nodiscard]] inline auto service_vm_policy(const pcr_policy& host, byte_view pcr13)
    -> tpm2::decoded<pcr_policy> {
    using result = tpm2::decoded<pcr_policy>;
    for (const auto p : firmware_pcrs) {
        if (!host.pinned.contains(p)) {
            return result::fail("the host has not enrolled: its firmware PCRs are not pinned");
        }
    }
    if (pcr13.size() != 32) {
        return result::fail("PCR 13 is not a SHA-256 digest");
    }
    if (!host.image.contains(image_pcr) || !host.provisioning) {
        return result::fail("a service VM's policy needs the host's PCR 11 and PCR 15");
    }
    pcr_policy out = host;
    out.pin_on_first_boot.clear();
    out.image[extra_files_pcr].assign(pcr13.begin(), pcr13.end());
    return out;
}

/// Begins a TPM enrollment for `host`. Faults (nothing committed, nothing
/// sent) for a host registered without an EK, an EK whose hash is not the
/// registered one, an unusable EK or AK, or an unusable policy.
[[nodiscard]] inline auto begin_tpm_enrollment(const registered_host& host, byte_view ek_public,
                                               byte_view ak_public, const pcr_policy& policy,
                                               clock_type::time_point now,
                                               const tpm2::random_fill& random = tpm2::os_random)
    -> tpm2::decoded<std::pair<tpm_challenge, tpm_session>> {
    using result = tpm2::decoded<std::pair<tpm_challenge, tpm_session>>;
    if (host.ek_hash.size() != 32) {
        return result::fail("host has no registered endorsement key");
    }
    auto ek = tpm2::parse_public(ek_public);
    if (!ek) {
        return result::fail("endorsement key: " + ek.error());
    }
    if (!detail::equal_ct(ek_hash(*ek), host.ek_hash)) {
        return result::fail("endorsement key is not the one registered for this host");
    }
    auto ak = tpm2::parse_public(ak_public);
    if (!ak) {
        return result::fail("attestation key: " + ak.error());
    }
    if (auto why = attestation_key_fault(*ak); !why.empty()) {
        return result::fail(why);
    }
    if (auto why = policy.fault(); !why.empty()) {
        return result::fail(why);
    }
    bytes credential(challenge_bytes);
    random(credential);
    auto blob = tpm2::make_credential(*ek, tpm2::name_of(*ak), credential, random);
    if (!blob) {
        OPENSSL_cleanse(credential.data(), credential.size());
        return result::fail(blob.error());
    }
    tpm_challenge challenge;
    challenge.id_object = blob->id_object;
    challenge.encrypted_secret = blob->encrypted_secret;
    challenge.nonce.resize(challenge_bytes);
    random(challenge.nonce);
    challenge.pcrs = policy.selection();
    tpm_session session;
    session.host_id = host.host_id;
    session.ek_public.assign(ek_public.begin(), ek_public.end());
    session.ak_public.assign(ak_public.begin(), ak_public.end());
    session.credential_digest = tpm2::digest(tpm2::alg::sha256, credential);
    OPENSSL_cleanse(credential.data(), credential.size());
    session.nonce = challenge.nonce;
    session.pcrs = challenge.pcrs;
    session.expires = now + session_lifetime;
    return std::pair{std::move(challenge), std::move(session)};
}

/// Begins a renewal for an enrolled host whose AK (`TPM2B_PUBLIC`) the
/// registry recorded at enrollment: a fresh nonce and the selection.
[[nodiscard]] inline auto begin_renewal(std::uint64_t host_id, byte_view ak_public,
                                        const pcr_policy& policy, clock_type::time_point now,
                                        const tpm2::random_fill& random = tpm2::os_random,
                                        std::string_view service = {})
    -> tpm2::decoded<std::pair<tpm_challenge, tpm_session>> {
    using result = tpm2::decoded<std::pair<tpm_challenge, tpm_session>>;
    auto ak = tpm2::parse_public(ak_public);
    if (!ak) {
        return result::fail("recorded attestation key: " + ak.error());
    }
    if (auto why = policy.fault(); !why.empty()) {
        return result::fail(why);
    }
    tpm_challenge challenge;
    challenge.nonce.resize(challenge_bytes);
    random(challenge.nonce);
    challenge.pcrs = policy.selection();
    tpm_session session;
    session.host_id = host_id;
    session.ak_public.assign(ak_public.begin(), ak_public.end());
    session.nonce = challenge.nonce;
    session.pcrs = challenge.pcrs;
    session.expires = now + session_lifetime;
    session.renewal = true;
    session.service = std::string(service);
    return std::pair{std::move(challenge), std::move(session)};
}

/// Begins the enrollment of `host`'s service VM for `service` (task 19b):
/// the host's EK through hull's TPM proxy, the VM's own fresh AK, and a
/// policy from `service_vm_policy`. The caller has checked that the host
/// enrolled and that its layout runs that service
/// (`service_vm_enrollment_fault`).
[[nodiscard]] inline auto begin_service_vm_enrollment(
    const registered_host& host, std::string_view service, byte_view ek_public, byte_view ak_public,
    const pcr_policy& policy, clock_type::time_point now,
    const tpm2::random_fill& random = tpm2::os_random)
    -> tpm2::decoded<std::pair<tpm_challenge, tpm_session>> {
    using result = tpm2::decoded<std::pair<tpm_challenge, tpm_session>>;
    if (!enrolls_here(service)) {
        return result::fail(
            "only an S3 service VM enrolls with metal; khold's enrolls with "
            "cert_request");
    }
    if (!policy.pin_on_first_boot.empty()) {
        return result::fail("a service VM's policy must not pin PCRs");
    }
    auto begun = begin_tpm_enrollment(host, ek_public, ak_public, policy, now, random);
    if (!begun) {
        return begun;
    }
    auto pair = std::move(begun).value();
    pair.second.service = std::string(service);
    return pair;
}

/// Finishes an enrollment or renewal begun with `session` under `policy`
/// (which must be the policy the session was begun with: the selection is
/// checked against both).
[[nodiscard]] inline auto finish_tpm_enrollment(const tpm_session& session,
                                                const tpm_evidence& evidence,
                                                const pcr_policy& policy,
                                                clock_type::time_point now) -> enrollment_verdict {
    enrollment_verdict out;
    if (now >= session.expires) {
        out.failure = "enrollment session expired; begin again";
        return out;
    }
    if (policy.selection() != session.pcrs) {
        out.failure = "PCR policy changed since the session began; begin again";
        return out;
    }
    auto ak = tpm2::parse_public(session.ak_public);
    if (!ak) {
        out.failure = "attestation key: " + ak.error();
        return out;
    }
    if (!session.renewal) {
        // Credential activation first: until it passes, the AK is any key.
        if (!detail::equal_ct(tpm2::digest(tpm2::alg::sha256, evidence.credential),
                              session.credential_digest)) {
            out.failure =
                "credential does not match: the attestation key is not in the registered TPM";
            return out;
        }
    } else if (!evidence.credential.empty()) {
        out.failure = "a renewal carries no credential";
        return out;
    }
    auto quote = check_quote(*ak, evidence.quote_attest, evidence.quote_signature, session.nonce,
                             evidence.pcr_values, policy);
    out.mismatches = quote.mismatches;
    out.measurements = quote.measurements;
    out.clock = quote.clock;
    if (!quote.ok()) {
        out.failure = quote.failure;
        return out;
    }
    auto csr = check_csr(evidence.csr_pem, session_common_name(session));
    if (!csr) {
        out.failure = csr.error();
        return out;
    }
    auto key = tpm2::parse_public(evidence.key_public);
    if (!key) {
        out.failure = "TLS key: " + key.error();
        return out;
    }
    if (auto why =
            check_key_binding(*ak, *key, evidence.certify_attest, evidence.certify_signature, *csr);
        !why.empty()) {
        out.failure = why;
        return out;
    }
    if (!session.service.empty() &&
        (!quote.newly_pinned.empty() || !quote.attested_provisioning.empty())) {
        // A service VM pins nothing: its host already did, and the VM is
        // held to the PCR 15 its host attested.
        out.failure = "a service VM's policy must not pin PCRs";
        return out;
    }
    out.newly_pinned = quote.newly_pinned;
    out.attested_provisioning = quote.attested_provisioning;
    out.csr_pem = csr->pem;
    out.ak_public = session.ak_public;
    out.key_public = evidence.key_public;
    out.trust_level = trust::tpm;
    return out;
}

/// Whether a certificate valid from `not_before` to `not_after` is due for
/// renewal at `now`: less than a third of its lifetime left, the point
/// antikythera's roles renew at (`role_identity.hpp`).
[[nodiscard]] constexpr auto renewal_due(clock_type::time_point not_before,
                                         clock_type::time_point not_after,
                                         clock_type::time_point now) noexcept -> bool {
    return now >= not_after - (not_after - not_before) / 3;
}

/// The longest an enrollment window may stay open (Requirement 6.2).
inline constexpr std::chrono::minutes max_window{60};

/// An operator-opened enrollment window for one host without a TPM.
struct enrollment_window {
    std::uint64_t host_id = 0;
    /// The registered MAC address the enrollment must come from,
    /// lower-case `aa:bb:cc:dd:ee:ff`.
    std::string mac;
    clock_type::time_point expires;
    /// When set, the operator confirms the fingerprint the host shows
    /// before the certificate is issued.
    bool confirm_fingerprint = false;
    /// The fingerprint the operator confirmed, once they have.
    std::optional<std::string> confirmed_fingerprint;
    /// One use: set once a certificate was issued through the window.
    bool used = false;
};

namespace detail {

inline auto canonical_mac(std::string_view mac) -> std::optional<std::string> {
    if (mac.size() != 17) {
        return std::nullopt;
    }
    std::string out;
    for (std::size_t i = 0; i < mac.size(); ++i) {
        const char c = mac[i];
        if (i % 3 == 2) {
            if (c != ':' && c != '-') {
                return std::nullopt;
            }
            out.push_back(':');
        } else if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            out.push_back(c);
        } else if (c >= 'A' && c <= 'F') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            return std::nullopt;
        }
    }
    return out;
}

}  // namespace detail

/// Opens a window (`OpenEnrollmentWindow`). Refused for an `antikythera`
/// host (Requirement 6.3), for a MAC address that is malformed or not one
/// of `registered_macs`, and for a duration above 60 minutes or not
/// positive.
[[nodiscard]] inline auto open_enrollment_window(
    const registered_host& host, const std::vector<std::string>& registered_macs,
    std::string_view mac, std::chrono::seconds duration, bool confirm_fingerprint,
    clock_type::time_point now) -> tpm2::decoded<enrollment_window> {
    using result = tpm2::decoded<enrollment_window>;
    if (host.kind == host_kind::antikythera) {
        return result::fail("an antikythera host enrolls only with its TPM");
    }
    if (duration <= std::chrono::seconds::zero() || duration > max_window) {
        return result::fail("an enrollment window lasts more than 0 and at most 60 minutes");
    }
    const auto canon = detail::canonical_mac(mac);
    if (!canon) {
        return result::fail("MAC address is malformed");
    }
    if (std::ranges::none_of(registered_macs, [&](const std::string& m) {
            return detail::canonical_mac(m) == canon;
        })) {
        return result::fail("MAC address is not registered for this host");
    }
    enrollment_window w;
    w.host_id = host.host_id;
    w.mac = *canon;
    w.expires = now + duration;
    w.confirm_fingerprint = confirm_fingerprint;
    return w;
}

/// Checks an enrollment through `window`: open, unused, from its MAC
/// address, with a valid CSR naming the host, and (when the window asks)
/// a key whose fingerprint the operator confirmed. The caller marks the
/// window used when it commits the issuance. A refusal that only waits on
/// the operator's confirmation says so, so the boot layer can tell the host
/// to retry.
[[nodiscard]] inline auto check_window_enrollment(const enrollment_window& window,
                                                  std::string_view from_mac,
                                                  std::string_view csr_pem,
                                                  clock_type::time_point now)
    -> enrollment_verdict {
    enrollment_verdict out;
    if (window.used) {
        out.failure = "enrollment window was already used";
        return out;
    }
    if (now >= window.expires) {
        out.failure = "enrollment window has closed";
        return out;
    }
    if (detail::canonical_mac(from_mac) != window.mac) {
        out.failure = "enrollment came from another MAC address than the window's";
        return out;
    }
    auto csr = check_csr(csr_pem, host_common_name(window.host_id));
    if (!csr) {
        out.failure = csr.error();
        return out;
    }
    if (window.confirm_fingerprint) {
        if (!window.confirmed_fingerprint) {
            out.failure = "waiting for the operator to confirm the key fingerprint " +
                          key_fingerprint(csr->spki);
            return out;
        }
        if (*window.confirmed_fingerprint != key_fingerprint(csr->spki)) {
            out.failure = "key fingerprint is not the one the operator confirmed";
            return out;
        }
    }
    out.csr_pem = csr->pem;
    out.trust_level = trust::window;
    return out;
}

}  // namespace kythira::metal
