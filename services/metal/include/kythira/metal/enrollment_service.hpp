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
/// Service VMs (task 19b's `"service": "s3_storage"`) are refused here
/// for now: their policy needs PCR 13 from the image catalog, which
/// task 7 records when it publishes a hull image with its extra files.

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_issuer.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>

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

inline auto session_from(const host_record& h) -> tpm_session {
    const auto& e = *h.enrollment;
    tpm_session s;
    s.host_id = h.host_id;
    s.ek_public = e.ek_public;
    s.ak_public = e.ak_public;
    s.credential_digest = e.credential_digest;
    s.nonce = e.nonce;
    s.pcrs.assign(e.pcrs.begin(), e.pcrs.end());
    s.expires = at_ms(e.expires_ms);
    s.renewal = e.renewal;
    return s;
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
/// `linux` host must have that file; an antikythera host boots without
/// one (helm).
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
    p.pin_on_first_boot.clear();
    for (const auto pcr : firmware_pcrs) {
        if (!p.pinned.contains(pcr)) {
            p.pin_on_first_boot.push_back(pcr);
        }
    }
    p.provisioning = provisioning_pcr_for(sm, h.host_id);
    if (!p.provisioning && h.kind == host_kind::linux_host) {
        return result::fail("no provisioning file was served to the host in this state");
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

inline auto service_refused() -> enrollment_answer {
    return refuse(501, "not_allowed",
                  "a service VM enrolls here once the image catalog records PCR 13 (task 7)");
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
        return detail::service_refused();
    }
    std::optional<detail::enrollment_view> v;
    if (!detail::read_view(registry, req->host_id, v)) {
        return detail::unavailable();
    }
    if (!v) {
        return detail::refuse(404, "unknown_host", "no such host");
    }
    if (boot_node && v->host.boot_node != *boot_node) {
        return detail::refuse(403, "not_allowed", "the host is not this boot node's");
    }
    const auto actor = detail::actor_for(req->host_id, boot_node);
    if (v->host.state == host_state::booting) {
        // The role image is up and enrolling: the host's own move.
        const auto r =
            registry.propose({.now_ms = now_ms,
                              .actor = actor,
                              .op = transition_command{.host_id = req->host_id,
                                                       .from = host_state::booting,
                                                       .to = host_state::enrolling,
                                                       .expected_version = v->host.version,
                                                       .reason = "enrollment begun"}});
        if (!r) {
            return detail::unavailable();
        }
        v.reset();
        if (!detail::read_view(registry, req->host_id, v) || !v) {
            return detail::unavailable();
        }
    }
    if (v->host.state != host_state::enrolling) {
        return detail::refuse(409, "not_allowed",
                              "the host is " + std::string(to_string(v->host.state)) +
                                  "; it enrolls only once its role image boots");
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
        return detail::service_refused();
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
    if (h.state != host_state::enrolling || !h.enrollment || h.enrollment->renewal) {
        return detail::refuse(409, "no_session", "no enrollment session is open; begin again");
    }
    if (!v->policy) {
        return detail::refuse(409, "not_allowed", v->policy_fault);
    }
    const auto verdict = finish_tpm_enrollment(detail::session_from(h), req->evidence, *v->policy,
                                               detail::at_ms(now_ms));
    const auto actor = detail::actor_for(h.host_id, boot_node);
    if (!verdict.accepted()) {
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
    auto id = decode_renew_begin_request(body);
    if (!id) {
        return detail::refuse(400, "bad_request", id.error());
    }
    if (*id != caller.host_id) {
        return detail::refuse(403, "not_allowed", "a host renews only its own certificate");
    }
    std::optional<detail::enrollment_view> v;
    if (!detail::read_view(registry, *id, v)) {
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
    if (!req->service.empty()) {
        return detail::service_refused();
    }
    if (req->host_id != caller.host_id) {
        return detail::refuse(403, "not_allowed", "a host renews only its own certificate");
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

/// Where an enrolled host renews: the data members' uplink listener, over
/// mutual TLS with its current certificate (task 8b-3).
inline constexpr std::string_view host_renew_begin_path = "/kythira-metal/v1/host/renew/begin";
inline constexpr std::string_view host_renew_finish_path = "/kythira-metal/v1/host/renew/finish";

/// The host a mutual-TLS client certificate names: exactly one
/// `urn:kythira:metal:host:<id>` URI SAN (a service VM's
/// `...:service:<name>` is not a host), with its serial. Nothing for any
/// other certificate.
[[nodiscard]] inline auto renewal_caller_from(const std::vector<std::string>& uri_sans,
                                              std::string_view serial_hex)
    -> std::optional<renewal_caller> {
    std::optional<renewal_caller> out;
    for (const auto& uri : uri_sans) {
        if (!uri.starts_with(host_uri_prefix)) {
            continue;
        }
        const std::string_view digits = std::string_view(uri).substr(host_uri_prefix.size());
        std::uint64_t id = 0;
        const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
        if (ec != std::errc{} || end != digits.data() + digits.size() || id == 0 ||
            digits.front() == '0') {
            continue;  // a service VM's, or not a host id
        }
        if (out) {
            return std::nullopt;  // two hosts: neither
        }
        out = renewal_caller{.host_id = id, .serial_hex = std::string(serial_hex)};
    }
    if (out && serial_hex.empty()) {
        return std::nullopt;
    }
    return out;
}

/// Serves a renewal call on the uplink listener from a client whose
/// verified certificate carries `uri_sans` and `serial_hex`; nothing when
/// `path` is not one. A certificate naming no host is refused (403).
[[nodiscard]] inline auto serve_host_renewal(
    registry_access& registry, const host_certificate_issuer& issuer, std::string_view method,
    std::string_view path, std::string_view body, const std::vector<std::string>& uri_sans,
    std::string_view serial_hex, std::int64_t now_ms) -> std::optional<enrollment_answer> {
    if (path != host_renew_begin_path && path != host_renew_finish_path) {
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
                              "renewal needs the host's own certificate (one "
                              "urn:kythira:metal:host:<id> name)");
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
