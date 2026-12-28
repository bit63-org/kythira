// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file host_checks_wire.hpp
/// @brief A host's self-check report on the wire, signed by the host and
///        verified by the data layer (.kiro/specs/metal-host-lifecycle/
///        task 9b, Requirement 7.1).
///
/// The host's role image posts its report to its boot node's
/// `POST /v1/checks`, which relays the body unchanged over the uplink
/// (`POST /kythira-metal/v1/boot/checks`), or hands it to the registry
/// when the boot node sits beside the data layer. The body is
///
/// ```json
/// {"Report": "<base64 of the report's JSON>",
///  "Certificate": "<the host's certificate, PEM>",
///  "Signature": "<base64 of a SHA-256 signature over the report's bytes>"}
/// ```
///
/// signed with the host's TLS key, the TPM key its certificate was issued
/// for at enrollment (ECDSA as DER, or RSA PKCS#1 v1.5). The data layer
/// takes it only when the certificate chains to the hosts' CA, names the
/// host the report names (`CN=kythira-metal-host-<id>`), carries the
/// serial on the host's record, and the signature verifies over the exact
/// bytes the report arrived as, so a boot node relays a report but can
/// neither make nor change one. Signing the bytes rather than a
/// re-serialised object leaves no canonical form to agree on.
///
/// The report itself:
///
/// ```json
/// {"HostId": 7, "Seq": 12, "MemoryBytes": 274877906944, "Cpus": 64,
///  "Iommu": true, "SecureBoot": true,
///  "Drives": [{"Serial": "S1", "Healthy": true, "IommuGroup": 11, "Alone": true}],
///  "Links": [{"Name": "eth0", "Mbps": 25000, "Storage": true}],
///  "Topology": {"IommuStrict": true,
///               "Nodes": [{"Id": 0, "Cpus": "0-31", "MemoryMib": 131072}],
///               "Cores": ["0,32"], "DriveNodes": {"S1": 0}}}
/// ```
///
/// `Seq` is the checks step the report finishes; `Topology` is optional.
/// Decoders refuse unknown fields, missing fields, wrong types, numbers
/// out of range and bodies past 512 KiB.

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/host_checks.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>

#include <raft/certificate_serial.hpp>
#include <raft/certificate_serial_x509.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <boost/json.hpp>

#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <kythira/metal/host_checks_json.hpp>

namespace kythira::metal {

/// Signs `report` (its JSON bytes) with `key`, as the host's role image
/// does with its TPM key, and for tests and simulated hosts.
[[nodiscard]] inline auto sign_checks(std::string report, std::string certificate_pem,
                                      EVP_PKEY* key) -> signed_checks {
    checks_detail::owned<EVP_MD_CTX> ctx(EVP_MD_CTX_new());
    std::size_t n = 0;
    const auto* data = reinterpret_cast<const unsigned char*>(report.data());
    if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1 ||
        EVP_DigestSign(ctx.get(), nullptr, &n, data, report.size()) != 1) {
        throw std::runtime_error("sign_checks: the key cannot sign");
    }
    bytes sig(n);
    if (EVP_DigestSign(ctx.get(), sig.data(), &n, data, report.size()) != 1) {
        throw std::runtime_error("sign_checks: signing failed");
    }
    sig.resize(n);
    return {.report = std::move(report),
            .certificate_pem = std::move(certificate_pem),
            .signature = std::move(sig)};
}

// ---- the data layer's side ----------------------------------------------------------

/// Verifies signed reports against the CA that issues host certificates.
class checks_verifier {
public:
    /// Trusts the certificates in the PEM file `ca_file`. Throws
    /// `std::invalid_argument` when it holds none.
    explicit checks_verifier(const std::filesystem::path& ca_file) : _store(X509_STORE_new()) {
        if (!_store || X509_STORE_load_file(_store.get(), ca_file.c_str()) != 1) {
            throw std::invalid_argument("no CA certificates in " + ca_file.string());
        }
    }

    /// The report, when `s` is `host_id`'s, signed with the certificate
    /// whose serial the record holds (`serial_hex`), at `now_s` (seconds
    /// since the epoch); otherwise why not.
    [[nodiscard]] auto verify(const signed_checks& s, std::uint64_t host_id,
                              std::string_view serial_hex, std::int64_t now_s) const
        -> tpm2::decoded<checks_submission> {
        namespace cd = checks_detail;
        using result = tpm2::decoded<checks_submission>;
        const auto want = raft::testing::certificate_serial::parse(serial_hex);
        if (!want) {
            return result::fail("the host has no certificate on its record");
        }
        auto cert = cd::read_certificate(s.certificate_pem);
        if (!cert) {
            return result::fail("Certificate is not a PEM certificate");
        }
        cd::owned<X509_STORE_CTX> ctx(X509_STORE_CTX_new());
        if (!ctx || X509_STORE_CTX_init(ctx.get(), _store.get(), cert.get(), nullptr) != 1) {
            return result::fail("the certificate cannot be checked");
        }
        X509_STORE_CTX_set_purpose(ctx.get(), X509_PURPOSE_SSL_CLIENT);
        X509_VERIFY_PARAM_set_time(X509_STORE_CTX_get0_param(ctx.get()),
                                   static_cast<time_t>(now_s));
        if (X509_verify_cert(ctx.get()) != 1) {
            return result::fail(std::string("the certificate does not chain to the hosts' CA: ") +
                                X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx.get())));
        }
        if (cd::common_name(cert.get()) != host_common_name(host_id)) {
            return result::fail("the certificate is not host " + std::to_string(host_id) + "'s");
        }
        if (raft::testing::serial_of(cert.get()) != want) {
            return result::fail("the certificate is not the one on the host's record");
        }
        EVP_PKEY* key = X509_get0_pubkey(cert.get());
        cd::owned<EVP_MD_CTX> md(EVP_MD_CTX_new());
        if (key == nullptr || !md ||
            EVP_DigestVerifyInit(md.get(), nullptr, EVP_sha256(), nullptr, key) != 1 ||
            EVP_DigestVerify(md.get(), s.signature.data(), s.signature.size(),
                             reinterpret_cast<const unsigned char*>(s.report.data()),
                             s.report.size()) != 1) {
            return result::fail("the signature does not verify");
        }
        auto sub = decode_checks_json(s.report);
        if (!sub) {
            return result::fail("Report: " + sub.error());
        }
        if (sub->host_id != host_id) {
            return result::fail("the report names another host");
        }
        return sub;
    }

private:
    checks_detail::owned<X509_STORE> _store;
};

/// What the data layer answers a report: the HTTP status, and for 200 the
/// step's outcome (`done` or `failed`) and detail; otherwise why not.
struct checks_answer {
    unsigned status = 200;
    std::string outcome;
    std::string detail;
    /// On a 409 to a host whose signature verified: the checks step it is
    /// on now, which a host learns this way (task 7b) since its
    /// provisioning file is written before the step begins.
    std::optional<std::uint64_t> current_seq = {};
};

[[nodiscard]] inline auto encode_checks_answer(const checks_answer& a) -> std::string {
    if (a.status != 200) {
        boost::json::object o{{"message", a.detail}};
        if (a.current_seq) {
            o["CurrentSeq"] = *a.current_seq;
        }
        return boost::json::serialize(o);
    }
    return boost::json::serialize(
        boost::json::object{{"Outcome", a.outcome}, {"Detail", a.detail}});
}

/// Takes a signed report (`body`), relayed by `boot_node` or, beside the
/// data layer, by none: verifies it against the host's record and commits
/// it, finishing the host's checks step (`report_checks_command`).
[[nodiscard]] inline auto accept_checks(registry_access& registry, const checks_verifier& verifier,
                                        std::string_view body,
                                        const std::optional<std::string>& boot_node,
                                        std::int64_t now_ms) -> checks_answer {
    auto s = decode_signed_checks(body);
    if (!s) {
        return {.status = 400, .detail = s.error()};
    }
    // The host it claims to be, read before anything is verified only to
    // find the record to verify against.
    auto claimed = decode_checks_json(s->report);
    if (!claimed) {
        return {.status = 400, .detail = "Report: " + claimed.error()};
    }
    std::optional<host_record> h;
    if (!registry.read([&](const registry_state_machine<>& sm) {
            if (const auto* p = sm.host(claimed->host_id)) {
                h = *p;
            }
        })) {
        return {.status = 503, .detail = "the registry is unreachable"};
    }
    if (!h) {
        return {.status = 404, .detail = "no such host"};
    }
    if (boot_node && h->boot_node != *boot_node) {
        return {.status = 403, .detail = "the host is not this boot node's"};
    }
    if (h->certificate_serial.empty()) {
        return {.status = 409, .detail = "the host has not enrolled"};
    }
    auto sub = verifier.verify(*s, h->host_id, h->certificate_serial, now_ms / 1000);
    if (!sub) {
        return {.status = 403, .detail = sub.error()};
    }
    const auto seq = sub->seq;
    if (h->state != host_state::checking && holds_certificate(h->state)) {
        // A host that enrolled again in place after a reboot (az-cold-start
        // task 10) took its checks when it entered service, and its state
        // does not change: nothing is open to take them.
        return {.status = 200,
                .outcome = "done",
                .detail = "the host is " + std::string(to_string(h->state)) +
                          "; no checks step is open, so the report is not recorded"};
    }
    // Only the host can sign, so only the host learns its step: a report
    // for another step is answered with the current one, and the host
    // signs again for it. The report stays bound to a step, so an old one
    // cannot pass a later boot's checks.
    if (h->step.kind == step_kind::checks && h->step.state_entered == h->state_entered &&
        h->step.seq != seq &&
        (h->step.status != step_status::done && h->step.status != step_status::failed)) {
        return {.status = 409,
                .detail = "step " + std::to_string(seq) + " is not current",
                .current_seq = h->step.seq};
    }
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = boot_node ? "host/" + std::to_string(h->host_id) + " via boot-node/" + *boot_node
                            : "host/" + std::to_string(h->host_id),
         .op = report_checks_command{
             .host_id = h->host_id, .seq = seq, .report = std::move(sub).value().report}});
    if (!r) {
        return {.status = 503, .detail = "the report did not commit; send it again"};
    }
    if (!r->ok()) {
        return {.status = 409, .detail = r->detail};
    }
    checks_answer out{.status = 503, .outcome = {}, .detail = "the registry is unreachable"};
    (void)registry.read([&](const registry_state_machine<>& sm) {
        const auto* p = sm.host(h->host_id);
        if (p == nullptr) {
            return;
        }
        if (p->step.seq == seq) {
            out = {.status = 200,
                   .outcome = p->step.status == step_status::failed ? "failed" : "done",
                   .detail = p->step.detail};
        } else if (p->state == host_state::failed) {  // the engine has moved on
            out = {.status = 200, .outcome = "failed", .detail = p->failure_reason};
        } else {
            out = {.status = 200, .outcome = "done", .detail = {}};
        }
    });
    return out;
}

}  // namespace kythira::metal
