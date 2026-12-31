// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file enrollment_service.hpp
/// @brief The data layer serving TPM enrollment and renewal
///        (.kiro/specs/metal-host-lifecycle/ task 8b, Requirements 6.1,
///        6.4, 6.6 and 9.2).
///
/// Task 8 built the checks (`enrollment.hpp`) and the JSON
/// (`enrollment_json.hpp`); this is what answers them from the registry:
///
/// - `accept_enroll_begin` takes a `booting` host to `enrolling`, builds
///   its PCR policy from the registry (`enrollment_policy`), makes the
///   credential challenge and commits the session
///   (`begin_enrollment_command`) before answering, so whichever data
///   member answers the finish checks the same session.
/// - `accept_enroll_finish` checks the evidence against the committed
///   session, has the CA sign the CSR and moves the host to `checking`
///   with the certificate's serial, the firmware PCRs to pin and the
///   attestation key renewals are signed with. A genuine quote of an
///   unexpected boot fails the host with every mismatched PCR in the
///   reason (Requirement 6.6); any other refusal moves nothing, and the
///   host may finish again within the session or begin again.
/// - `accept_renew_begin` and `accept_renew_finish` do the same for an
///   enrolled host over mutual TLS: the caller is the host whose current
///   certificate it presented, the quote is signed by the attestation key
///   recorded at enrollment, and the new certificate's serial replaces
///   the old (`set_certificate_command`). A mismatched quote at renewal
///   cordons a host in service and fails any other (Requirement 9.2), and
///   no certificate is issued.
///
/// The certificate is issued before the registry records it. A host
/// whose finish is answered but whose transition does not commit holds a
/// certificate no record names: the checks, renewal and every mutual-TLS
/// call compare the serial on the record, so it is useless, and the host
/// finishes again.
///
/// An S3 service VM (task 19b's `"service": "s3_storage"`) enrolls and
/// renews through the same four calls (task 7c): admitted only once its
/// host has enrolled in this boot, against `service_vm_pcr_policy` with the
/// PCR 13 its host's image records (`PutImage` `Pcr13`), and kept in the
/// host's `service_credentials`, never in the host's own: it moves the
/// host nowhere, and a mismatched quote fails the VM's call, not the host,
/// since hull's proxy quotes PCRs the host's own renewal checks. Its
/// renewal caller is the certificate's one
/// `urn:kythira:metal:host:<id>:service:s3_storage` name.
///
/// Service VMs and hosts whose helm runs on the host itself (profile
/// `kvm`, custody `tpm` / `software`) are served only in a build with
/// cardless antikythera hosts (`build_options.hpp`, antikythera's
/// cardless-host-option Requirement 3.2). Without them the service VM
/// paths are compiled out, and every call for a service VM or for such a
/// host is refused with `cardless_hosts_off`, before anything is
/// recorded; the registry's records and codecs are the same either way.

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/build_options.hpp>
#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_issuer.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
#include <kythira/metal/service_vm_enrollment.hpp>
#endif

#include <raft/certificate_authority.hpp>

#include <boost/json.hpp>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

/// What the CA gives back for a host's CSR.
struct issued_host_certificate {
    std::string certificate_pem;
    std::string chain_pem;
    /// The certificate's serial as the registry records it (lower-case hex).
    std::string serial_hex;
    /// RFC 3339, as the reply carries it.
    std::string not_after;
    /// SHA-256 of the issuing CA's public key (SubjectPublicKeyInfo DER),
    /// which the registry records with the serial (task 14a-2).
    bytes issuer_key_sha256;
};

/// Signs a checked request; fails with why it could not.
using host_certificate_issuer =
    std::function<tpm2::decoded<issued_host_certificate>(const host_certificate_request&)>;

namespace detail {

inline auto not_after_of(const std::string& certificate_pem) -> std::optional<std::string> {
    const std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(certificate_pem.data(), static_cast<int>(certificate_pem.size())),
        &BIO_free);
    if (!bio) {
        return std::nullopt;
    }
    const std::unique_ptr<X509, decltype(&X509_free)> cert(
        PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free);
    if (!cert) {
        return std::nullopt;
    }
    std::tm tm{};
    if (ASN1_TIME_to_tm(X509_get0_notAfter(cert.get()), &tm) != 1) {
        return std::nullopt;
    }
    char out[32];
    if (std::strftime(out, sizeof(out), "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) {
        return std::nullopt;
    }
    return std::string(out);
}

/// SHA-256 of the SubjectPublicKeyInfo of the first certificate in `pem`.
inline auto key_sha256_of(const std::string& pem) -> std::optional<bytes> {
    const std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    if (!bio) {
        return std::nullopt;
    }
    const std::unique_ptr<X509, decltype(&X509_free)> cert(
        PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free);
    if (!cert) {
        return std::nullopt;
    }
    unsigned char* der = nullptr;
    const int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert.get()), &der);
    if (n <= 0) {
        return std::nullopt;
    }
    auto out = tpm2::digest(tpm2::alg::sha256, tpm2::byte_view(der, static_cast<std::size_t>(n)));
    OPENSSL_free(der);
    return out;
}

inline auto at_ms(std::int64_t ms) -> clock_type::time_point {
    return clock_type::time_point(std::chrono::milliseconds(ms));
}

inline auto short_hex(const bytes& b) -> std::string {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < b.size() && i < 8; ++i) {
        out += digits[b[i] >> 4U];
        out += digits[b[i] & 0xfU];
    }
    return b.size() > 8 ? out + "..." : out;
}

/// Every mismatched PCR, for the host's failure reason (Requirement 6.6).
inline auto describe(const std::vector<pcr_mismatch>& mismatches, std::string_view when)
    -> std::string {
    std::string out = "attestation " + std::string(when) + ":";
    for (const auto& m : mismatches) {
        out += " PCR " + std::to_string(m.pcr) + " is " + short_hex(m.reported) + ", expected " +
               (m.expected.empty() ? std::string("a pinned value") : short_hex(m.expected)) + ";";
    }
    out.pop_back();
    if (out.size() > registry_limits::reason) {
        out.resize(registry_limits::reason);
    }
    return out;
}

inline auto session_from(std::uint64_t host_id, const enrollment_session_record& e,
                         std::string_view service = {}) -> tpm_session {
    tpm_session s;
    s.service = std::string(service);
    s.host_id = host_id;
    s.ek_public = e.ek_public;
    s.ak_public = e.ak_public;
    s.credential_digest = e.credential_digest;
    s.nonce = e.nonce;
    s.pcrs.assign(e.pcrs.begin(), e.pcrs.end());
    s.expires = at_ms(e.expires_ms);
    s.renewal = e.renewal;
    return s;
}

inline auto session_from(const host_record& h) -> tpm_session {
    return session_from(h.host_id, *h.enrollment);
}

inline auto record_from(const tpm_session& s, std::int64_t now_ms) -> enrollment_session_record {
    return {.ek_public = s.ek_public,
            .ak_public = s.ak_public,
            .credential_digest = s.credential_digest,
            .nonce = s.nonce,
            .pcrs = {s.pcrs.begin(), s.pcrs.end()},
            .expires_ms =
                now_ms +
                std::chrono::duration_cast<std::chrono::milliseconds>(session_lifetime).count(),
            .renewal = s.renewal};
}

}  // namespace detail

/// The CA as an issuer: signs with `issue_host_certificate` (7 days, the
/// host's URI names) and reads back the serial and expiry.
[[nodiscard]] inline auto ca_issuer(raft::testing::certificate_authority& ca)
    -> host_certificate_issuer {
    return [&ca](const host_certificate_request& request) {
        using result = tpm2::decoded<issued_host_certificate>;
        try {
            auto pem = issue_host_certificate(ca, request);
            auto not_after = detail::not_after_of(pem.certificate_pem);
            if (!not_after) {
                return result::fail("the CA's certificate has no readable expiry");
            }
            auto issuer = detail::key_sha256_of(ca.root_certificate_pem());
            if (!issuer) {
                return result::fail("the CA's own certificate does not parse");
            }
            return result(issued_host_certificate{.certificate_pem = pem.certificate_pem,
                                                  .chain_pem = pem.chain_pem,
                                                  .serial_hex = pem.serial.to_hex(),
                                                  .not_after = *not_after,
                                                  .issuer_key_sha256 = std::move(*issuer)});
        } catch (const std::exception& e) {
            return result::fail(e.what());
        }
    };
}

/// What the PCRs of `h`'s current boot must hold: PCR 11 from its image's
/// record, the firmware PCRs it pinned (pinning those it has not), and
/// PCR 15 from the provisioning file its boot node served this boot. A
/// `linux` host must have that file. An antikythera host boots from the
/// AKPV frame its helm builds, never from that file (task 16): with helm
/// on a card or backplane the quote is the card's secure element's and
/// covers no PCR 15 at all. A host whose helm keeps its keys in the
/// host's TPM (`hosted_tpm`, task 21, Requirement 6.7) quotes PCRs 0-7,
/// 11, 13 and 15: all the firmware PCRs pinned at its first attested
/// boot, PCR 13 (the helm guest image) from its image's record, and PCR
/// 15 taken as hull-init measured the frame (`attest_provisioning`),
/// recorded for the boot and the bar its service VMs are held to.
[[nodiscard]] inline auto enrollment_policy(const registry_state_machine<>& sm,
                                            const host_record& h) -> tpm2::decoded<pcr_policy> {
    using result = tpm2::decoded<pcr_policy>;
    pcr_policy p;
    const auto* image = h.image_id == 0 ? nullptr : sm.image(h.image_id);
    if (image == nullptr) {
        return result::fail("the host has no image to expect measurements of");
    }
    if (!image->pcr11.empty()) {
        p.image[image_pcr] = image->pcr11;
    }
    for (const auto& [pcr, value] : h.pinned_pcrs) {
        p.pinned[pcr] = value;
    }
    const bool hosted = h.custody == key_custody::tpm;
    if (hosted) {
        if (image->pcr13.empty()) {
            return result::fail(
                "the host's helm runs on the host with its TPM, and its image "
                "records no PCR 13 for the helm guest image");
        }
        p.image[extra_files_pcr] = image->pcr13;
    }
    p.pin_on_first_boot.clear();
    const auto pin = [&](unsigned pcr) {
        if (!p.pinned.contains(pcr)) {
            p.pin_on_first_boot.push_back(pcr);
        }
    };
    if (hosted) {
        for (unsigned pcr = 0; pcr <= 7; ++pcr) {
            pin(pcr);
        }
    } else {
        for (const auto pcr : firmware_pcrs) {
            pin(pcr);
        }
    }
    if (h.kind == host_kind::antikythera) {
        p.attest_provisioning = hosted;
    } else {
        p.provisioning = provisioning_pcr_for(sm, h.host_id);
        if (!p.provisioning) {
            return result::fail("no provisioning file was served to the host in this state");
        }
    }
    if (auto why = p.fault(); !why.empty()) {
        return result::fail(why);
    }
    return p;
}

/// The status and JSON body of an answer.
struct enrollment_answer {
    unsigned status = 200;
    std::string body;
};

/// The host renewing, as its mutual-TLS certificate names it.
struct renewal_caller {
    std::uint64_t host_id = 0;
    std::string serial_hex;
    /// The service VM renewing (`s3_storage`, task 7c); empty for the host.
    std::string service;
    /// SHA-256 of the certificate's SubjectPublicKeyInfo, lower-case hex
    /// (`key_fingerprint`): a window host renews for this key (task 21b).
    std::string key_sha256_hex;
};

/// Whether two certificate serials in hex are the same number: the
/// registry records `certificate_serial::to_hex` (whole octets) and a TLS
/// listener reports the serial without leading zeros.
[[nodiscard]] inline auto same_serial(std::string_view a, std::string_view b) -> bool {
    const auto trim = [](std::string_view s) {
        while (s.size() > 1 && s.front() == '0') {
            s.remove_prefix(1);
        }
        return s;
    };
    if (a.empty() || b.empty()) {
        return false;
    }
    a = trim(a);
    b = trim(b);
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower(static_cast<unsigned char>(x)) ==
                      std::tolower(static_cast<unsigned char>(y));
           });
}

namespace detail {

inline auto refuse(unsigned status, std::string_view code, std::string_view message)
    -> enrollment_answer {
    return {.status = status, .body = encode_error_reply(code, message)};
}

inline auto unavailable() -> enrollment_answer {
    return refuse(503, "unavailable", "the registry is unreachable; try again");
}

/// In a build without cardless antikythera hosts, the refusal for a host
/// whose helm runs on the host itself (custody `tpm` / `software`, or a
/// recorded helm report of profile `kvm`); otherwise nothing.
inline auto cardless_refusal(const host_record& h) -> std::optional<enrollment_answer> {
    if (cardless_hosts_built || h.kind != host_kind::antikythera) {
        return std::nullopt;
    }
    if (h.custody != key_custody::none || (h.helm && h.helm->profile == "kvm")) {
        return refuse(
            403, "not_allowed",
            "the host's helm runs on the host (profile kvm): " + std::string(cardless_hosts_off));
    }
    return std::nullopt;
}

/// The same for a service VM, which runs only beside helm on such a host.
inline auto service_vm_refusal() -> enrollment_answer {
    return refuse(403, "not_allowed", "a service VM: " + std::string(cardless_hosts_off));
}

inline auto actor_for(std::uint64_t host_id, const std::optional<std::string>& boot_node)
    -> std::string {
    auto a = "host/" + std::to_string(host_id);
    return boot_node ? a + " via boot-node/" + *boot_node : a;
}

/// The host and, when it has one, its policy, read together.
struct enrollment_view {
    host_record host;
    std::optional<pcr_policy> policy;
    std::string policy_fault;
};

inline auto read_view(registry_access& registry, std::uint64_t host_id,
                      std::optional<enrollment_view>& out) -> bool {
    return registry.read([&](const registry_state_machine<>& sm) {
        const auto* h = sm.host(host_id);
        if (h == nullptr) {
            return;
        }
        enrollment_view v{.host = *h, .policy = std::nullopt, .policy_fault = {}};
        auto p = enrollment_policy(sm, *h);
        if (p) {
            v.policy = std::move(p).value();
        } else {
            v.policy_fault = p.error();
        }
        out = std::move(v);
    });
}

/// The host a begin that named none is (antikythera server-provisioning
/// Requirement 2.5): the one antikythera host whose registered EK hash is
/// `ek_public`'s. Only antikythera hosts are looked up, because only helm
/// runs from an image a whole fleet shares; a Kythira host's role image is
/// served to that host and names it. No match is `unknown_host`. The
/// registry already refuses to register one EK twice; should two records
/// ever share one, the begin is refused rather than guessed between. That
/// the caller holds the EK is what credential activation then proves,
/// exactly as for a begin that named its host. Sets `host_id` and returns
/// nothing when found, else the refusal (no `std::expected`: clang 18 with
/// libstdc++ lacks it).
inline auto antikythera_host_by_ek(registry_access& registry, tpm2::byte_view ek_public,
                                   std::uint64_t& host_id) -> std::optional<enrollment_answer> {
    auto ek = tpm2::parse_public(ek_public);
    if (!ek) {
        return refuse(403, "attestation_failed", "endorsement key: " + ek.error());
    }
    const auto hash = ek_hash(*ek);
    std::vector<std::uint64_t> found;
    if (!registry.read([&](const registry_state_machine<>& sm) {
            for (const auto& [id, h] : sm.hosts()) {
                if (h.kind == host_kind::antikythera && h.identity.ek_hash.size() == hash.size() &&
                    equal_ct(h.identity.ek_hash, hash)) {
                    found.push_back(id);
                }
            }
        })) {
        return unavailable();
    }
    if (found.empty()) {
        return refuse(404, "unknown_host",
                      "no antikythera host is registered with this endorsement key");
    }
    if (found.size() > 1) {
        return refuse(409, "not_allowed",
                      std::to_string(found.size()) +
                          " hosts are registered with this endorsement key; name the host");
    }
    host_id = found.front();
    return std::nullopt;
}

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
/// A service VM's host and, when it may enroll now, its policy (task 7c).
struct service_view {
    host_record host;
    std::optional<pcr_policy> policy;
    std::string policy_fault;

    [[nodiscard]] auto credential(service_kind s) const -> const service_credential* {
        const auto it = host.service_credentials.find(s);
        return it == host.service_credentials.end() ? nullptr : &it->second;
    }
};

inline auto read_service_view(registry_access& registry, std::uint64_t host_id,
                              service_kind service, std::optional<service_view>& out) -> bool {
    return registry.read([&](const registry_state_machine<>& sm) {
        const auto* h = sm.host(host_id);
        if (h == nullptr) {
            return;
        }
        service_view v{.host = *h, .policy = std::nullopt, .policy_fault = {}};
        const auto* image = h->image_id == 0 ? nullptr : sm.image(h->image_id);
        if (image == nullptr || image->pcr13.empty()) {
            v.policy_fault = "host " + std::to_string(host_id) +
                             "'s image records no PCR 13 for its service VMs";
        } else if (auto p = service_vm_pcr_policy(sm, host_id, service, image->pcr13)) {
            v.policy = std::move(p).value();
        } else {
            v.policy_fault = p.error();
        }
        out = std::move(v);
    });
}

/// The service named in a request that `decode_*` accepted, which is only
/// ever one that enrolls here.
inline auto service_of(std::string_view name) -> service_kind {
    return parse_service_kind(name).value_or(service_kind::s3_storage);
}

inline auto challenge_answer(const tpm_challenge& challenge) -> enrollment_answer {
    return {.status = 200,
            .body = encode_challenge(
                challenge, std::chrono::duration_cast<std::chrono::seconds>(session_lifetime))};
}

/// Proposes `session` as `service`'s on `host_id` and answers `challenge`.
inline auto commit_service_session(registry_access& registry, std::uint64_t host_id,
                                   service_kind service, const tpm_challenge& challenge,
                                   const tpm_session& session, std::string actor,
                                   std::int64_t now_ms) -> enrollment_answer {
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = std::move(actor),
         .op = begin_service_enrollment_command{
             .host_id = host_id, .service = service, .session = record_from(session, now_ms)}});
    if (!r) {
        return unavailable();
    }
    if (!r->ok()) {
        return refuse(409, "not_allowed", r->detail);
    }
    return challenge_answer(challenge);
}

/// Checks `evidence` against `service`'s open session, has the CA sign
/// and records the certificate. A mismatched quote refuses the call and
/// moves the host nowhere: the host's own renewal answers for its PCRs.
inline auto finish_service_session(registry_access& registry, const host_certificate_issuer& issuer,
                                   const service_view& v, std::string_view service_name,
                                   const tpm_evidence& evidence, byte_view host_frame, bool renewal,
                                   std::string actor, std::int64_t now_ms) -> enrollment_answer {
    const auto service = service_of(service_name);
    const auto* cred = v.credential(service);
    if (cred == nullptr || !cred->enrollment || cred->enrollment->renewal != renewal) {
        return refuse(409, "no_session",
                      renewal ? "no renewal session is open; begin again"
                              : "no enrollment session is open; begin again");
    }
    if (!v.policy) {
        return refuse(409, "not_allowed", v.policy_fault);
    }
    // The layout hull runs (task 16): sent with every enrollment, and
    // checked at a renewal that sends it too.
    if (!renewal || !host_frame.empty()) {
        if (auto why = service_vm_frame_fault(v.host, host_frame)) {
            return refuse(403, "attestation_failed", *why);
        }
    }
    const auto verdict =
        finish_tpm_enrollment(session_from(v.host.host_id, *cred->enrollment, service_name),
                              evidence, *v.policy, at_ms(now_ms));
    if (!verdict.accepted()) {
        return refuse(403, "attestation_failed",
                      verdict.mismatches.empty()
                          ? verdict.failure
                          : describe(verdict.mismatches, renewal ? "at service VM renewal"
                                                                 : "at service VM enrollment"));
    }
    auto issued = issuer({.host_id = v.host.host_id,
                          .kind = v.host.kind,
                          .csr_pem = verdict.csr_pem,
                          .validity = host_certificate_validity,
                          .service = std::string(service_name)});
    if (!issued) {
        return refuse(500, "unavailable", "the CA did not issue: " + issued.error());
    }
    const auto r = registry.propose({.now_ms = now_ms,
                                     .actor = std::move(actor),
                                     .op = set_service_certificate_command{
                                         .host_id = v.host.host_id,
                                         .service = service,
                                         .certificate_serial = issued->serial_hex,
                                         .ak_public = renewal ? cred->ak_public : verdict.ak_public,
                                         .certificate_issuer = issued->issuer_key_sha256}});
    if (!r) {
        return unavailable();
    }
    if (!r->ok()) {
        return refuse(409, "no_session", r->detail + "; begin again");
    }
    return {.status = 200,
            .body = encode_certificate_reply(issued->certificate_pem, issued->chain_pem,
                                             issued->not_after)};
}

inline auto service_actor(std::uint64_t host_id, std::string_view service,
                          const std::optional<std::string>& boot_node) -> std::string {
    auto a = "host/" + std::to_string(host_id) + "/service/" + std::string(service);
    return boot_node ? a + " via boot-node/" + *boot_node : a;
}

/// `begin` for a service VM (task 7c).
inline auto service_enroll_begin(registry_access& registry, const begin_request& req,
                                 const std::optional<std::string>& boot_node, std::int64_t now_ms,
                                 const tpm2::random_fill& random) -> enrollment_answer {
    const auto service = service_of(req.service);
    std::optional<service_view> v;
    if (!read_service_view(registry, req.host_id, service, v)) {
        return unavailable();
    }
    if (!v) {
        return refuse(404, "unknown_host", "no such host");
    }
    if (boot_node && v->host.boot_node != *boot_node) {
        return refuse(403, "not_allowed", "the host is not this boot node's");
    }
    if (!v->policy) {
        return refuse(409, "not_allowed", v->policy_fault);
    }
    auto begun =
        begin_service_vm_enrollment(service_vm_registered_host(v->host), req.service, req.ek_public,
                                    req.ak_public, *v->policy, at_ms(now_ms), random);
    if (!begun) {
        return refuse(403, "attestation_failed", begun.error());
    }
    const auto& [challenge, session] = *begun;
    return commit_service_session(registry, req.host_id, service, challenge, session,
                                  service_actor(req.host_id, req.service, boot_node), now_ms);
}

/// `finish` for a service VM (task 7c).
inline auto service_enroll_finish(registry_access& registry, const host_certificate_issuer& issuer,
                                  const finish_request& req,
                                  const std::optional<std::string>& boot_node, std::int64_t now_ms)
    -> enrollment_answer {
    std::optional<service_view> v;
    if (!read_service_view(registry, req.host_id, service_of(req.service), v)) {
        return unavailable();
    }
    if (!v) {
        return refuse(404, "unknown_host", "no such host");
    }
    if (boot_node && v->host.boot_node != *boot_node) {
        return refuse(403, "not_allowed", "the host is not this boot node's");
    }
    return finish_service_session(registry, issuer, *v, req.service, req.evidence, req.host_frame,
                                  false, service_actor(req.host_id, req.service, boot_node),
                                  now_ms);
}

/// The service view for a renewal by `caller`, or the refusal.
inline auto service_renewal_view(registry_access& registry, const renewal_caller& caller,
                                 std::optional<service_view>& v)
    -> std::optional<enrollment_answer> {
    if (!read_service_view(registry, caller.host_id, service_of(caller.service), v)) {
        return unavailable();
    }
    if (!v) {
        return refuse(404, "unknown_host", "no such host");
    }
    const auto* cred = v->credential(service_of(caller.service));
    if (cred == nullptr || !same_serial(cred->certificate_serial, caller.serial_hex)) {
        return refuse(403, "not_allowed",
                      "the certificate presented is not the service VM's current one");
    }
    return std::nullopt;
}
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

}  // namespace detail

/// `POST /v1/enroll/begin`, from the host's boot node `boot_node` (none
/// beside the data layer, where the boot surface is the data member's).
[[nodiscard]] inline auto accept_enroll_begin(registry_access& registry, std::string_view body,
                                              const std::optional<std::string>& boot_node,
                                              std::int64_t now_ms,
                                              const tpm2::random_fill& random = tpm2::os_random)
    -> enrollment_answer {
    auto req = decode_begin_request(body);
    if (!req) {
        return detail::refuse(400, "bad_request", req.error());
    }
    if (!req->service.empty()) {
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
        return detail::service_enroll_begin(registry, *req, boot_node, now_ms, random);
#else
        return detail::service_vm_refusal();
#endif
    }
    // A begin naming no host (antikythera server-provisioning Requirement
    // 2.5): the host is the one whose registered EK this is.
    std::uint64_t host_id = req->host_id;
    const bool found_by_ek = host_id == 0;
    if (found_by_ek) {
        if (auto refused = detail::antikythera_host_by_ek(registry, req->ek_public, host_id)) {
            return *std::move(refused);
        }
    }
    std::optional<detail::enrollment_view> v;
    if (!detail::read_view(registry, host_id, v)) {
        return detail::unavailable();
    }
    if (!v) {
        return detail::refuse(404, "unknown_host", "no such host");
    }
    if (boot_node && v->host.boot_node != *boot_node) {
        return detail::refuse(403, "not_allowed", "the host is not this boot node's");
    }
    if (auto refused = detail::cardless_refusal(v->host)) {
        return *refused;
    }
    const auto actor = detail::actor_for(host_id, boot_node);
    if (v->host.state == host_state::booting) {
        // The role image is up and enrolling: the host's own move.
        const auto r =
            registry.propose({.now_ms = now_ms,
                              .actor = actor,
                              .op = transition_command{.host_id = host_id,
                                                       .from = host_state::booting,
                                                       .to = host_state::enrolling,
                                                       .expected_version = v->host.version,
                                                       .reason = "enrollment begun"}});
        if (!r) {
            return detail::unavailable();
        }
        v.reset();
        if (!detail::read_view(registry, host_id, v) || !v) {
            return detail::unavailable();
        }
    }
    // An enrolled host that booted again (a power loss, its copy on the
    // drive) enrolls again in place (az-cold-start Requirement 9.2): the
    // same attested path, and its state is left as it is.
    const bool again = holds_certificate(v->host.state);
    if (v->host.state != host_state::enrolling && !again) {
        return detail::refuse(409, "not_allowed",
                              "the host is " + std::string(to_string(v->host.state)) +
                                  "; it enrolls only once its role image boots");
    }
    if (v->host.custody == key_custody::software) {
        // Custody disagreeing with how the host enrolls fails the
        // enrollment (Requirement 6.7): helm's keys in software come only
        // through a window.
        const std::string why =
            "helm keeps this host's keys in software, yet it enrolled with a TPM; such a host "
            "enrolls only through an enrollment window (Requirement 6.7)";
        if (again) {
            // Refused, not failed: what it serves with now is unchanged.
            return detail::refuse(403, "attestation_failed", why);
        }
        (void)registry.propose({.now_ms = now_ms,
                                .actor = actor,
                                .op = transition_command{.host_id = v->host.host_id,
                                                         .from = host_state::enrolling,
                                                         .to = host_state::failed,
                                                         .expected_version = v->host.version,
                                                         .reason = why}});
        return detail::refuse(403, "attestation_failed", why);
    }
    if (!v->policy) {
        return detail::refuse(409, "not_allowed", v->policy_fault);
    }
    auto begun = begin_tpm_enrollment(
        {.host_id = v->host.host_id, .kind = v->host.kind, .ek_hash = v->host.identity.ek_hash},
        req->ek_public, req->ak_public, *v->policy, detail::at_ms(now_ms), random);
    if (!begun) {
        return detail::refuse(403, "attestation_failed", begun.error());
    }
    auto [challenge, session] = std::move(begun).value();
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = actor,
         .op = begin_enrollment_command{.host_id = v->host.host_id,
                                        .session = detail::record_from(session, now_ms)}});
    if (!r) {
        return detail::unavailable();
    }
    if (!r->ok()) {
        return detail::refuse(409, "not_allowed", r->detail);
    }
    if (found_by_ek) {
        challenge.host_id = v->host.host_id;
    }
    return {.status = 200,
            .body = encode_challenge(
                challenge, std::chrono::duration_cast<std::chrono::seconds>(session_lifetime))};
}

/// `POST /v1/enroll/finish`, as `accept_enroll_begin`.
[[nodiscard]] inline auto accept_enroll_finish(registry_access& registry,
                                               const host_certificate_issuer& issuer,
                                               std::string_view body,
                                               const std::optional<std::string>& boot_node,
                                               std::int64_t now_ms) -> enrollment_answer {
    auto req = decode_finish_request(body);
    if (!req) {
        return detail::refuse(400, "bad_request", req.error());
    }
    if (!req->service.empty()) {
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
        return detail::service_enroll_finish(registry, issuer, *req, boot_node, now_ms);
#else
        return detail::service_vm_refusal();
#endif
    }
    std::optional<detail::enrollment_view> v;
    if (!detail::read_view(registry, req->host_id, v)) {
        return detail::unavailable();
    }
    if (!v) {
        return detail::refuse(404, "unknown_host", "no such host");
    }
    const auto& h = v->host;
    if (boot_node && h.boot_node != *boot_node) {
        return detail::refuse(403, "not_allowed", "the host is not this boot node's");
    }
    if (auto refused = detail::cardless_refusal(h)) {
        return *refused;
    }
    const bool again = holds_certificate(h.state);
    if ((h.state != host_state::enrolling && !again) || !h.enrollment || h.enrollment->renewal) {
        return detail::refuse(409, "no_session", "no enrollment session is open; begin again");
    }
    if (!v->policy) {
        return detail::refuse(409, "not_allowed", v->policy_fault);
    }
    const auto verdict = finish_tpm_enrollment(detail::session_from(h), req->evidence, *v->policy,
                                               detail::at_ms(now_ms));
    const auto actor = detail::actor_for(h.host_id, boot_node);
    if (!verdict.accepted()) {
        if (!verdict.mismatches.empty() && again) {
            // Firmware or image changed while the host was off: out of
            // service at once, as at renewal (Requirement 9.2).
            const auto why = detail::describe(verdict.mismatches, "at enrollment");
            const auto to =
                h.state == host_state::in_service ? host_state::cordoned : host_state::failed;
            if (allowed_transition(h.state, to)) {
                (void)registry.propose({.now_ms = now_ms,
                                        .actor = actor,
                                        .op = transition_command{.host_id = h.host_id,
                                                                 .from = h.state,
                                                                 .to = to,
                                                                 .expected_version = h.version,
                                                                 .reason = why}});
            }
            return detail::refuse(403, "attestation_failed", why);
        }
        if (!verdict.mismatches.empty()) {
            // A genuine quote of a boot the registry does not expect.
            (void)registry.propose(
                {.now_ms = now_ms,
                 .actor = actor,
                 .op = transition_command{
                     .host_id = h.host_id,
                     .from = host_state::enrolling,
                     .to = host_state::failed,
                     .expected_version = h.version,
                     .reason = detail::describe(verdict.mismatches, "at enrollment")}});
            return detail::refuse(403, "attestation_failed",
                                  detail::describe(verdict.mismatches, "at enrollment"));
        }
        return detail::refuse(403, "attestation_failed", verdict.failure);
    }
    auto issued = issuer({.host_id = h.host_id, .kind = h.kind, .csr_pem = verdict.csr_pem});
    if (!issued) {
        return detail::refuse(500, "unavailable", "the CA did not issue: " + issued.error());
    }
    if (again) {
        // Its firmware PCRs were pinned at its first enrollment, so the
        // quote matched them and pins nothing new.
        const auto r = registry.propose(
            {.now_ms = now_ms,
             .actor = actor,
             .op = set_certificate_command{.host_id = h.host_id,
                                           .certificate_serial = issued->serial_hex,
                                           .certificate_issuer = issued->issuer_key_sha256,
                                           .provisioning_pcr = verdict.attested_provisioning,
                                           .ak_public = verdict.ak_public}});
        if (!r) {
            return detail::unavailable();
        }
        if (!r->ok()) {
            return detail::refuse(409, "no_session", r->detail + "; begin again");
        }
        return {.status = 200,
                .body = encode_certificate_reply(issued->certificate_pem, issued->chain_pem,
                                                 issued->not_after)};
    }
    transition_command t{.host_id = h.host_id,
                         .from = host_state::enrolling,
                         .to = host_state::checking,
                         .expected_version = h.version,
                         .reason = "enrolled",
                         .certificate_serial = issued->serial_hex};
    for (const auto& [pcr, value] : verdict.newly_pinned) {
        t.pinned_pcrs[pcr] = value;
    }
    t.ak_public = verdict.ak_public;
    t.certificate_issuer = issued->issuer_key_sha256;
    t.provisioning_pcr = verdict.attested_provisioning;
    const auto r = registry.propose({.now_ms = now_ms, .actor = actor, .op = std::move(t)});
    if (!r) {
        return detail::unavailable();
    }
    if (!r->ok()) {
        return detail::refuse(409, "no_session", r->detail + "; begin again");
    }
    return {.status = 200,
            .body = encode_certificate_reply(issued->certificate_pem, issued->chain_pem,
                                             issued->not_after)};
}

/// `POST /v1/enroll/renew/begin` from `caller`, over mutual TLS.
[[nodiscard]] inline auto accept_renew_begin(registry_access& registry, std::string_view body,
                                             const renewal_caller& caller, std::int64_t now_ms,
                                             const tpm2::random_fill& random = tpm2::os_random)
    -> enrollment_answer {
    auto rb = decode_renew_begin_request(body);
    if (!rb) {
        return detail::refuse(400, "bad_request", rb.error());
    }
    if (rb->host_id != caller.host_id || rb->service != caller.service) {
        return detail::refuse(403, "not_allowed", "a host renews only its own certificate");
    }
    if (!caller.service.empty()) {
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
        std::optional<detail::service_view> sv;
        if (auto refused = detail::service_renewal_view(registry, caller, sv)) {
            return *refused;
        }
        if (!sv->policy) {
            return detail::refuse(409, "not_allowed", sv->policy_fault);
        }
        const auto service = detail::service_of(caller.service);
        auto begun = begin_renewal(caller.host_id, sv->credential(service)->ak_public, *sv->policy,
                                   detail::at_ms(now_ms), random, caller.service);
        if (!begun) {
            return detail::refuse(409, "not_allowed", begun.error());
        }
        const auto& [challenge, session] = *begun;
        return detail::commit_service_session(
            registry, caller.host_id, service, challenge, session,
            detail::service_actor(caller.host_id, caller.service, std::nullopt), now_ms);
#else
        return detail::service_vm_refusal();
#endif
    }
    std::optional<detail::enrollment_view> v;
    if (!detail::read_view(registry, rb->host_id, v)) {
        return detail::unavailable();
    }
    if (!v) {
        return detail::refuse(404, "unknown_host", "no such host");
    }
    const auto& h = v->host;
    if (!same_serial(h.certificate_serial, caller.serial_hex)) {
        return detail::refuse(403, "not_allowed",
                              "the certificate presented is not the host's current one");
    }
    if (auto refused = detail::cardless_refusal(h)) {
        return *refused;
    }
    if (h.ak_public.empty()) {
        return detail::refuse(409, "not_allowed",
                              "the host enrolled without an attestation key on record; it "
                              "enrolls again at its next boot");
    }
    if (!v->policy) {
        return detail::refuse(409, "not_allowed", v->policy_fault);
    }
    auto begun = begin_renewal(h.host_id, h.ak_public, *v->policy, detail::at_ms(now_ms), random);
    if (!begun) {
        return detail::refuse(409, "not_allowed", begun.error());
    }
    auto [challenge, session] = std::move(begun).value();
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = "host/" + std::to_string(h.host_id),
         .op = begin_enrollment_command{.host_id = h.host_id,
                                        .session = detail::record_from(session, now_ms)}});
    if (!r) {
        return detail::unavailable();
    }
    if (!r->ok()) {
        return detail::refuse(409, "not_allowed", r->detail);
    }
    return {.status = 200,
            .body = encode_challenge(
                challenge, std::chrono::duration_cast<std::chrono::seconds>(session_lifetime))};
}

/// `POST /v1/enroll/renew/finish` from `caller`, over mutual TLS.
[[nodiscard]] inline auto accept_renew_finish(registry_access& registry,
                                              const host_certificate_issuer& issuer,
                                              std::string_view body, const renewal_caller& caller,
                                              std::int64_t now_ms) -> enrollment_answer {
    auto req = decode_finish_request(body);
    if (!req) {
        return detail::refuse(400, "bad_request", req.error());
    }
    if (req->host_id != caller.host_id || req->service != caller.service) {
        return detail::refuse(403, "not_allowed", "a host renews only its own certificate");
    }
    if (!caller.service.empty()) {
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
        std::optional<detail::service_view> sv;
        if (auto refused = detail::service_renewal_view(registry, caller, sv)) {
            return *refused;
        }
        return detail::finish_service_session(
            registry, issuer, *sv, caller.service, req->evidence, req->host_frame, true,
            detail::service_actor(caller.host_id, caller.service, std::nullopt), now_ms);
#else
        return detail::service_vm_refusal();
#endif
    }
    std::optional<detail::enrollment_view> v;
    if (!detail::read_view(registry, req->host_id, v)) {
        return detail::unavailable();
    }
    if (!v) {
        return detail::refuse(404, "unknown_host", "no such host");
    }
    const auto& h = v->host;
    if (!same_serial(h.certificate_serial, caller.serial_hex)) {
        return detail::refuse(403, "not_allowed",
                              "the certificate presented is not the host's current one");
    }
    if (auto refused = detail::cardless_refusal(h)) {
        return *refused;
    }
    if (!h.enrollment || !h.enrollment->renewal) {
        return detail::refuse(409, "no_session", "no renewal session is open; begin again");
    }
    if (!v->policy) {
        return detail::refuse(409, "not_allowed", v->policy_fault);
    }
    const auto verdict = finish_tpm_enrollment(detail::session_from(h), req->evidence, *v->policy,
                                               detail::at_ms(now_ms));
    const auto actor = "host/" + std::to_string(h.host_id);
    if (!verdict.accepted()) {
        if (!verdict.mismatches.empty()) {
            // Firmware or image changed without the registry knowing
            // (Requirement 9.2): out of service at once.
            const auto why = detail::describe(verdict.mismatches, "at renewal");
            const auto to =
                h.state == host_state::in_service ? host_state::cordoned : host_state::failed;
            if (allowed_transition(h.state, to)) {
                (void)registry.propose({.now_ms = now_ms,
                                        .actor = actor,
                                        .op = transition_command{.host_id = h.host_id,
                                                                 .from = h.state,
                                                                 .to = to,
                                                                 .expected_version = h.version,
                                                                 .reason = why}});
            }
            return detail::refuse(403, "attestation_failed", why);
        }
        return detail::refuse(403, "attestation_failed", verdict.failure);
    }
    auto issued = issuer({.host_id = h.host_id, .kind = h.kind, .csr_pem = verdict.csr_pem});
    if (!issued) {
        return detail::refuse(500, "unavailable", "the CA did not issue: " + issued.error());
    }
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = actor,
         .op = set_certificate_command{.host_id = h.host_id,
                                       .certificate_serial = issued->serial_hex,
                                       .certificate_issuer = issued->issuer_key_sha256,
                                       .provisioning_pcr = verdict.attested_provisioning}});
    if (!r) {
        return detail::unavailable();
    }
    if (!r->ok()) {
        return detail::refuse(409, "not_allowed", r->detail);
    }
    return {.status = 200,
            .body = encode_certificate_reply(issued->certificate_pem, issued->chain_pem,
                                             issued->not_after)};
}

/// Where an enrolled host renews: the data members' uplink listener, over
/// mutual TLS with its current certificate (task 8b-3).
inline constexpr std::string_view host_renew_begin_path = "/kythira-metal/v1/host/renew/begin";
inline constexpr std::string_view host_renew_finish_path = "/kythira-metal/v1/host/renew/finish";
/// Where a host that enrolled through a window renews (task 21b): a CSR
/// for its current key, no quote (Requirement 6.8).
inline constexpr std::string_view host_renew_window_path = "/kythira-metal/v1/host/renew/window";

/// The host or service VM a mutual-TLS client certificate names: exactly
/// one `urn:kythira:metal:host:<id>` URI SAN, or one
/// `urn:kythira:metal:host:<id>:service:<service>` for a service VM whose
/// service enrolls here (task 7c), with its serial. Nothing for any other
/// certificate, nor for one naming two.
[[nodiscard]] inline auto renewal_caller_from(const std::vector<std::string>& uri_sans,
                                              std::string_view serial_hex)
    -> std::optional<renewal_caller> {
    constexpr std::string_view service_infix = ":service:";
    std::optional<renewal_caller> out;
    for (const auto& uri : uri_sans) {
        if (!uri.starts_with(host_uri_prefix)) {
            continue;
        }
        std::string_view digits = std::string_view(uri).substr(host_uri_prefix.size());
        std::string service;
        if (const auto at = digits.find(service_infix); at != std::string_view::npos) {
            service = std::string(digits.substr(at + service_infix.size()));
            digits = digits.substr(0, at);
            if (!enrolls_here(service)) {
                continue;
            }
        }
        std::uint64_t id = 0;
        const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
        if (ec != std::errc{} || end != digits.data() + digits.size() || id == 0 ||
            digits.front() == '0') {
            continue;  // not a host id
        }
        if (out) {
            return std::nullopt;  // two names: neither
        }
        out = renewal_caller{
            .host_id = id, .serial_hex = std::string(serial_hex), .service = std::move(service)};
    }
    if (out && serial_hex.empty()) {
        return std::nullopt;
    }
    return out;
}

/// `POST /v1/enroll/window` (task 21b, Requirements 6.2 and 6.7): a host
/// enrolls inside the window the operator opened for it, from one of its
/// registered MACs, with a CSR naming it; no quote. Its role image must be
/// up (`booting` or `enrolling`). The certificate's trust is `window`, or
/// `hosted_software` for an antikythera host whose helm keeps its keys in
/// software, the one antikythera host a window opens for. The window is
/// used up by the enrollment.
[[nodiscard]] inline auto accept_window_enroll(registry_access& registry,
                                               const host_certificate_issuer& issuer,
                                               std::string_view body,
                                               const std::optional<std::string>& boot_node,
                                               std::int64_t now_ms) -> enrollment_answer {
    auto req = decode_window_request(body);
    if (!req) {
        return detail::refuse(400, "bad_request", req.error());
    }
    std::optional<host_record> h;
    if (!registry.read([&](const registry_state_machine<>& sm) {
            if (const auto* p = sm.host(req->host_id)) {
                h = *p;
            }
        })) {
        return detail::unavailable();
    }
    if (!h) {
        return detail::refuse(404, "unknown_host", "no such host");
    }
    if (boot_node && h->boot_node != *boot_node) {
        return detail::refuse(403, "not_allowed", "the host is not this boot node's");
    }
    if (auto refused = detail::cardless_refusal(*h)) {
        return *refused;
    }
    if (h->window_expires_ms == 0 || now_ms >= h->window_expires_ms) {
        return detail::refuse(403, "not_allowed",
                              "no enrollment window is open for the host (OpenEnrollmentWindow)");
    }
    const auto mac = canonical_mac(req->mac);
    if (!mac || std::ranges::find(h->identity.macs, *mac) == h->identity.macs.end()) {
        return detail::refuse(403, "not_allowed",
                              "the window is for the host's registered MACs only");
    }
    // A host that enrolled through a window and holds a certificate enrolls
    // through the next window in place (az-cold-start Requirement 9.3);
    // the registry opened that window only for such a host.
    const bool again = holds_certificate(h->state);
    if (h->state != host_state::booting && h->state != host_state::enrolling && !again) {
        return detail::refuse(409, "not_allowed",
                              "the host is " + std::string(to_string(h->state)) +
                                  "; it enrolls only once its role image boots");
    }
    auto csr = check_csr(req->csr_pem, host_common_name(h->host_id));
    if (!csr) {
        return detail::refuse(400, "bad_request", csr.error());
    }
    // Requirement 6.2: a MAC is easy to claim, so by default the window
    // enrolls only the key whose fingerprint the operator read on the
    // host's console and confirmed. Until then the host is told its own
    // fingerprint and tries again.
    if (h->window_confirm) {
        const auto fingerprint = key_fingerprint(csr->spki);
        if (h->window_fingerprint.empty()) {
            return detail::refuse(409, "awaiting_confirmation",
                                  "the operator has not confirmed this host's key; confirm "
                                  "fingerprint " +
                                      fingerprint + " with ConfirmEnrollmentWindow");
        }
        if (h->window_fingerprint != fingerprint) {
            return detail::refuse(
                403, "not_allowed",
                "the key is not the one the operator confirmed (fingerprint " + fingerprint + ")");
        }
    }
    const auto actor = detail::actor_for(h->host_id, boot_node) + " (enrollment window)";
    auto version = h->version;
    if (h->state == host_state::booting) {
        const auto r = registry.propose(
            {.now_ms = now_ms,
             .actor = actor,
             .op = transition_command{.host_id = h->host_id,
                                      .from = host_state::booting,
                                      .to = host_state::enrolling,
                                      .expected_version = version,
                                      .reason = "enrollment through a window begun"}});
        if (!r) {
            return detail::unavailable();
        }
        if (!r->ok()) {
            return detail::refuse(409, "not_allowed", r->detail);
        }
        version = r->version;
    }
    auto issued = issuer({.host_id = h->host_id, .kind = h->kind, .csr_pem = csr->pem});
    if (!issued) {
        return detail::refuse(500, "unavailable", "the CA did not issue: " + issued.error());
    }
    if (again) {
        const auto r = registry.propose(
            {.now_ms = now_ms,
             .actor = actor,
             .op = set_certificate_command{.host_id = h->host_id,
                                           .certificate_serial = issued->serial_hex,
                                           .certificate_issuer = issued->issuer_key_sha256,
                                           .by_window = true}});
        if (!r) {
            return detail::unavailable();
        }
        if (!r->ok()) {
            return detail::refuse(409, "not_allowed", r->detail);
        }
        return {.status = 200,
                .body = encode_certificate_reply(issued->certificate_pem, issued->chain_pem,
                                                 issued->not_after)};
    }
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = actor,
         .op = transition_command{.host_id = h->host_id,
                                  .from = host_state::enrolling,
                                  .to = host_state::checking,
                                  .expected_version = version,
                                  .reason = "enrolled through a window",
                                  .certificate_serial = issued->serial_hex,
                                  .certificate_issuer = issued->issuer_key_sha256}});
    if (!r) {
        return detail::unavailable();
    }
    if (!r->ok()) {
        return detail::refuse(409, "not_allowed", r->detail);
    }
    return {.status = 200,
            .body = encode_certificate_reply(issued->certificate_pem, issued->chain_pem,
                                             issued->not_after)};
}

/// `POST /kythira-metal/v1/host/renew/window` from `caller` over mutual TLS
/// (task 21b, Requirement 6.8): a host that enrolled through a window
/// renews with a CSR for the key its current certificate holds. Its trust
/// stays what it was; a TPM is a new enrollment.
[[nodiscard]] inline auto accept_window_renew(registry_access& registry,
                                              const host_certificate_issuer& issuer,
                                              std::string_view body, const renewal_caller& caller,
                                              std::int64_t now_ms) -> enrollment_answer {
    auto csr_pem = decode_window_renew_request(body);
    if (!csr_pem) {
        return detail::refuse(400, "bad_request", csr_pem.error());
    }
    if (!caller.service.empty()) {
        return detail::refuse(403, "not_allowed", "a service VM renews with its quote");
    }
    std::optional<host_record> h;
    if (!registry.read([&](const registry_state_machine<>& sm) {
            if (const auto* p = sm.host(caller.host_id)) {
                h = *p;
            }
        })) {
        return detail::unavailable();
    }
    if (!h) {
        return detail::refuse(404, "unknown_host", "no such host");
    }
    if (!same_serial(h->certificate_serial, caller.serial_hex)) {
        return detail::refuse(403, "not_allowed", "renewal needs the host's current certificate");
    }
    if (auto refused = detail::cardless_refusal(*h)) {
        return *refused;
    }
    if (h->trust_level != trust::window && h->trust_level != trust::hosted_software) {
        return detail::refuse(403, "not_allowed",
                              "the host enrolled with its TPM: it renews with a fresh quote");
    }
    auto csr = check_csr(*csr_pem, host_common_name(h->host_id));
    if (!csr) {
        return detail::refuse(400, "bad_request", csr.error());
    }
    if (caller.key_sha256_hex.empty() || key_fingerprint(csr->spki) != caller.key_sha256_hex) {
        return detail::refuse(403, "not_allowed",
                              "the CSR is not for the key of the certificate renewing "
                              "(Requirement 6.8)");
    }
    auto issued = issuer({.host_id = h->host_id, .kind = h->kind, .csr_pem = csr->pem});
    if (!issued) {
        return detail::refuse(500, "unavailable", "the CA did not issue: " + issued.error());
    }
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = "host/" + std::to_string(h->host_id),
         .op = set_certificate_command{.host_id = h->host_id,
                                       .certificate_serial = issued->serial_hex,
                                       .certificate_issuer = issued->issuer_key_sha256}});
    if (!r) {
        return detail::unavailable();
    }
    if (!r->ok()) {
        return detail::refuse(409, "not_allowed", r->detail);
    }
    return {.status = 200,
            .body = encode_certificate_reply(issued->certificate_pem, issued->chain_pem,
                                             issued->not_after)};
}

/// Serves a renewal call on the uplink listener from a client whose
/// verified certificate carries `uri_sans` and `serial_hex`; nothing when
/// `path` is not one. A certificate naming no host is refused (403).
[[nodiscard]] inline auto serve_host_renewal(
    registry_access& registry, const host_certificate_issuer& issuer, std::string_view method,
    std::string_view path, std::string_view body, const std::vector<std::string>& uri_sans,
    std::string_view serial_hex, std::int64_t now_ms, std::string_view key_sha256_hex = {})
    -> std::optional<enrollment_answer> {
    if (path != host_renew_begin_path && path != host_renew_finish_path &&
        path != host_renew_window_path) {
        return std::nullopt;
    }
    if (method != "POST") {
        return detail::refuse(405, "bad_request", "use POST");
    }
    if (body.size() > max_enrollment_body) {
        return detail::refuse(413, "bad_request", "the request is larger than 64 KiB");
    }
    const auto caller = renewal_caller_from(uri_sans, serial_hex);
    if (!caller) {
        return detail::refuse(403, "not_allowed",
                              "renewal needs the host's or its service VM's own "
                              "certificate (one urn:kythira:metal:host:<id> name)");
    }
    if (path == host_renew_window_path) {
        auto c = *caller;
        c.key_sha256_hex = std::string(key_sha256_hex);
        return accept_window_renew(registry, issuer, body, c, now_ms);
    }
    return path == host_renew_begin_path
               ? accept_renew_begin(registry, body, *caller, now_ms)
               : accept_renew_finish(registry, issuer, body, *caller, now_ms);
}

/// The data layer's enrollment handler for the boot surface beside it
/// (`local_uplink::take_enrollment`) and the uplink from boot nodes apart
/// (`serve_boot_uplink`): `begin` and `finish` against `registry`, signed
/// by `issuer`. Both must outlive it.
[[nodiscard]] inline auto make_enrollment_handler(registry_access& registry,
                                                  const host_certificate_issuer& issuer)
    -> enrollment_handler {
    return [&registry, &issuer](
               std::string_view step, std::string_view body,
               const std::optional<std::string>& boot_node,
               std::int64_t now_ms) -> std::optional<std::pair<unsigned, std::string>> {
        enrollment_answer a;
        if (step == "begin") {
            a = accept_enroll_begin(registry, body, boot_node, now_ms);
        } else if (step == "finish") {
            a = accept_enroll_finish(registry, issuer, body, boot_node, now_ms);
        } else if (step == "window") {
            a = accept_window_enroll(registry, issuer, body, boot_node, now_ms);
        } else {
            a = detail::refuse(404, "bad_request", "no such enrollment step");
        }
        if (a.status == 503) {
            return std::nullopt;
        }
        return std::pair{a.status, std::move(a.body)};
    };
}

/// The data layer's renewal handler, for the simulated hosts (task 14a-2):
/// as the uplink listener's renewal, with the caller already named.
[[nodiscard]] inline auto make_renewal_handler(registry_access& registry,
                                               const host_certificate_issuer& issuer)
    -> host_renewal_handler {
    return [&registry, &issuer](
               std::string_view step, std::string_view body, std::uint64_t host_id,
               std::string_view serial_hex,
               std::int64_t now_ms) -> std::optional<std::pair<unsigned, std::string>> {
        const renewal_caller caller{.host_id = host_id, .serial_hex = std::string(serial_hex)};
        auto a = step == "begin" ? accept_renew_begin(registry, body, caller, now_ms)
                                 : accept_renew_finish(registry, issuer, body, caller, now_ms);
        if (a.status == 503) {
            return std::nullopt;
        }
        return std::pair{a.status, std::move(a.body)};
    };
}

}  // namespace kythira::metal
