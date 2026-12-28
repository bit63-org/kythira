// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 8 (Requirements 6.1-6.6, 9.1-9.2): TPM enrollment, renewal and
// enrollment windows.
//
// - The swtpm vectors finish an enrollment: credential, quote, certify and
//   the CSR the TPM key signed all pass; PCRs 0, 2 and 7 are learned.
// - Each check refuses on its own: wrong credential (AK not in the
//   registered TPM), wrong nonce, PCR values that do not hash to the quote,
//   an image, provisioning or pinned PCR that differs (recorded as
//   mismatches, nothing issued), a CSR for another name or another key,
//   an expired session, a changed policy.
// - Begin refuses an EK that is not the registered one and keys that are
//   not fixed to the TPM.
// - A full begin/finish with the simulated TPM, then renewals: a firmware
//   change after pinning refuses the renewal with the mismatch (the caller
//   cordons, Requirement 9.2).
// - Windows: antikythera hosts refused, 60-minute cap, registered MAC
//   only, one use, fingerprint confirmation.
// - The issuer names the host (and the antikythera server) and caps
//   validity at 7 days.

#define BOOST_TEST_MODULE metal_enrollment_test

#include <boost/test/unit_test.hpp>

#include "metal_tpm_test_util.hpp"

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_issuer.hpp>
#include <kythira/metal/enrollment_service.hpp>
#include <kythira/metal/service_vm_enrollment.hpp>
#include <kythira/metal/simulated_tpm.hpp>

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <string>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace sw = kythira::metal::test::swtpm;
namespace mt = kythira::metal::test;

namespace {

const auto t0 = m::clock_type::time_point{} + std::chrono::hours(24 * 365 * 56);

auto contains(const std::string& s, std::string_view what) -> bool {
    return s.find(what) != std::string::npos;
}

// A deterministic random source, so challenges are reproducible.
auto counting_random() -> t2::random_fill {
    auto n = std::make_shared<std::uint8_t>(0);
    return [n](std::span<std::uint8_t> out) {
        for (auto& b : out) {
            b = (*n)++;
        }
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(swtpm_vectors_enroll) {
    const auto policy = mt::vector_policy();
    BOOST_TEST((policy.selection() == std::vector<unsigned>{0, 2, 7, 11, 15}));
    const auto v =
        m::finish_tpm_enrollment(mt::vector_session(policy, t0), mt::vector_evidence(), policy, t0);
    BOOST_REQUIRE_MESSAGE(v.accepted(), v.failure);
    BOOST_TEST((v.trust_level == m::trust::tpm));
    BOOST_TEST(v.mismatches.empty());
    BOOST_TEST(v.newly_pinned.size() == 3U);
    BOOST_TEST(v.newly_pinned.at(0) == sw::pcr0);
    BOOST_TEST(v.newly_pinned.at(7) == sw::pcr7);
    BOOST_TEST(v.measurements.size() == 5U);
    BOOST_TEST(v.csr_pem == std::string(sw::csr_pem));
    BOOST_TEST(v.ak_public == sw::ak_public);

    // Pinned and matching: accepted, nothing new to pin.
    auto pinned = policy;
    pinned.pinned = {{0, sw::pcr0}, {2, sw::pcr2}, {7, sw::pcr7}};
    const auto again =
        m::finish_tpm_enrollment(mt::vector_session(pinned, t0), mt::vector_evidence(), pinned, t0);
    BOOST_REQUIRE_MESSAGE(again.accepted(), again.failure);
    BOOST_TEST(again.newly_pinned.empty());
}

BOOST_AUTO_TEST_CASE(rsa_attestation_key_quote_checks) {
    const auto ak = t2::parse_public(sw::ak_rsa_public);
    const auto q = m::check_quote(*ak, sw::quote_rsa_attest, sw::quote_rsa_signature, sw::nonce,
                                  mt::vector_pcrs(), mt::vector_policy());
    BOOST_TEST(q.ok(), q.failure);
}

BOOST_AUTO_TEST_CASE(each_check_refuses_on_its_own) {
    const auto policy = mt::vector_policy();
    const auto session = mt::vector_session(policy, t0);
    const auto finish = [&](const m::tpm_evidence& e) {
        return m::finish_tpm_enrollment(session, e, policy, t0);
    };

    auto e = mt::vector_evidence();
    e.credential[0] ^= 1U;
    auto v = finish(e);
    BOOST_TEST(!v.accepted());
    BOOST_TEST(contains(v.failure, "not in the registered TPM"));

    auto other_nonce = session;
    other_nonce.nonce[0] ^= 1U;
    v = m::finish_tpm_enrollment(other_nonce, mt::vector_evidence(), policy, t0);
    BOOST_TEST(contains(v.failure, "nonce"));

    e = mt::vector_evidence();
    e.pcr_values[2][0] ^= 1U;  // a value the quote does not cover
    v = finish(e);
    BOOST_TEST(contains(v.failure, "do not hash to the quoted digest"));
    BOOST_TEST(v.mismatches.empty());

    e = mt::vector_evidence();
    e.pcr_values.erase(15);
    BOOST_TEST(contains(finish(e).failure, "do not match the selection"));

    e = mt::vector_evidence();
    e.quote_signature.back() ^= 1U;
    BOOST_TEST(contains(finish(e).failure, "signature does not verify"));

    e = mt::vector_evidence();
    e.csr_pem =
        m::simulated_tpm::make_csr("kythira-metal-host-8", m::simulated_tpm::new_p256().get());
    BOOST_TEST(contains(finish(e).failure, "CN=kythira-metal-host-7"));

    // A CSR for the right name with a software key the AK never certified.
    auto stray = m::simulated_tpm::new_p256();
    e = mt::vector_evidence();
    e.csr_pem = m::simulated_tpm::make_csr(sw::common_name, stray.get());
    BOOST_TEST(contains(finish(e).failure, "not the certified TLS key"));

    // A TLS key that is not the certified one.
    e = mt::vector_evidence();
    e.key_public = sw::ak_public;
    BOOST_TEST(!finish(e).accepted());

    BOOST_TEST(contains(
        m::finish_tpm_enrollment(session, mt::vector_evidence(), policy, session.expires).failure,
        "expired"));

    auto changed = policy;
    changed.pin_on_first_boot = {0, 7};
    BOOST_TEST(
        contains(m::finish_tpm_enrollment(session, mt::vector_evidence(), changed, t0).failure,
                 "policy changed"));
}

BOOST_AUTO_TEST_CASE(unexpected_measurements_are_recorded_not_accepted) {
    // Requirement 6.6: a genuine quote of another image, another
    // provisioning file or other firmware fails with every mismatch listed.
    auto policy = mt::vector_policy();
    policy.image[m::image_pcr] = mt::sha256("another image");
    policy.provisioning = m::provisioning_pcr_value(t2::bytes{'x'});
    policy.pinned[7] = mt::sha256("other secure boot keys");
    auto v =
        m::finish_tpm_enrollment(mt::vector_session(policy, t0), mt::vector_evidence(), policy, t0);
    BOOST_TEST(!v.accepted());
    BOOST_REQUIRE(v.mismatches.size() == 3U);
    BOOST_TEST(v.mismatches[0].pcr == 7U);
    BOOST_TEST(v.mismatches[0].reported == sw::pcr7);
    BOOST_TEST(v.mismatches[1].pcr == 11U);
    BOOST_TEST(v.mismatches[2].pcr == 15U);
    BOOST_TEST(v.mismatches[2].reported == sw::pcr15);
    BOOST_TEST(v.measurements.size() == 5U);
    BOOST_TEST(v.newly_pinned.empty());
    BOOST_TEST(v.csr_pem.empty());
}

BOOST_AUTO_TEST_CASE(policy_faults) {
    m::pcr_policy p;
    p.image[24] = t2::bytes(32);
    BOOST_TEST(!p.fault().empty());
    p = {};
    p.image[11] = t2::bytes(20);
    BOOST_TEST(!p.fault().empty());
    p = {};
    p.image[15] = t2::bytes(32);
    p.provisioning = t2::bytes(32);
    BOOST_TEST(!p.fault().empty());
    p = {};
    p.pin_on_first_boot.clear();
    BOOST_TEST(!p.fault().empty());
}

BOOST_AUTO_TEST_CASE(begin_checks_the_registered_identity) {
    m::simulated_tpm tpm;
    const m::registered_host host{9, m::host_kind::antikythera, m::ek_hash(tpm.ek_public())};
    const auto ek = m::tpm2b_public(tpm.ek_public());
    const auto ak = m::tpm2b_public(tpm.ak_public());
    m::pcr_policy policy;

    BOOST_TEST(m::begin_tpm_enrollment(host, ek, ak, policy, t0).ok());

    m::simulated_tpm other;
    const auto r =
        m::begin_tpm_enrollment(host, m::tpm2b_public(other.ek_public()), ak, policy, t0);
    BOOST_TEST(contains(r.error(), "not the one registered"));

    m::registered_host no_tpm = host;
    no_tpm.ek_hash.clear();
    BOOST_TEST(!m::begin_tpm_enrollment(no_tpm, ek, ak, policy, t0).ok());

    // An AK that is not restricted could sign a forged quote.
    auto key = m::simulated_tpm::new_p256();
    const auto loose = m::tpm2b_public(m::ecc_public_area(key.get(), m::tls_key_attributes));
    BOOST_TEST(contains(m::begin_tpm_enrollment(host, ek, loose, policy, t0).error(),
                        "restricted signing key"));
    // An AK that could leave the TPM proves nothing.
    const auto movable =
        m::tpm2b_public(m::ecc_public_area(key.get(), m::ak_attributes & ~t2::attr::fixed_tpm));
    BOOST_TEST(contains(m::begin_tpm_enrollment(host, ek, movable, policy, t0).error(),
                        "fixed to its TPM"));
}

BOOST_AUTO_TEST_CASE(simulated_host_enrolls_and_renews) {
    m::simulated_tpm tpm;
    tpm.extend(0, t2::bytes{'f', 'w'});
    tpm.extend(7, t2::bytes{'s', 'b'});
    tpm.extend(m::image_pcr, t2::bytes{'u', 'k', 'i'});
    const t2::bytes provisioning{'i', 'd', '=', '4', '2'};
    tpm.extend(m::provisioning_pcr, provisioning);

    const m::registered_host host{42, m::host_kind::linux_host, m::ek_hash(tpm.ek_public())};
    m::pcr_policy policy;
    policy.image[m::image_pcr] = tpm.pcr(m::image_pcr);
    policy.provisioning = m::provisioning_pcr_value(provisioning);

    auto begun =
        m::begin_tpm_enrollment(host, m::tpm2b_public(tpm.ek_public()),
                                m::tpm2b_public(tpm.ak_public()), policy, t0, counting_random());
    BOOST_REQUIRE_MESSAGE(begun.ok(), begun.error());
    const auto& [challenge, session] = *begun;
    // The committed session never holds the credential itself.
    BOOST_TEST(session.credential_digest.size() == 32U);
    BOOST_TEST(challenge.nonce.size() == 32U);
    auto v = m::finish_tpm_enrollment(session, tpm.evidence(challenge, 42), policy,
                                      t0 + std::chrono::minutes(1));
    BOOST_REQUIRE_MESSAGE(v.accepted(), v.failure);
    BOOST_TEST(v.newly_pinned.size() == 3U);

    // The registry pins the firmware PCRs; a renewal with the same boot
    // passes and carries no credential.
    policy.pinned = v.newly_pinned;
    auto renew = m::begin_renewal(42, v.ak_public, policy, t0 + std::chrono::hours(100));
    BOOST_REQUIRE(renew.ok());
    BOOST_TEST(renew->first.id_object.empty());
    auto evidence = tpm.evidence(renew->first, 42);
    BOOST_TEST(evidence.credential.empty());
    v = m::finish_tpm_enrollment(renew->second, evidence, policy, t0 + std::chrono::hours(100));
    BOOST_REQUIRE_MESSAGE(v.accepted(), v.failure);

    // A credential on a renewal is refused (renewals never activate).
    evidence.credential = t2::bytes(32, 1);
    BOOST_TEST(
        !m::finish_tpm_enrollment(renew->second, evidence, policy, t0 + std::chrono::hours(100))
             .accepted());

    // Firmware changed without the registry knowing (Requirement 9.2).
    tpm.extend(0, t2::bytes{'u', 'p', 'd', 'a', 't', 'e'});
    renew = m::begin_renewal(42, v.ak_public, policy, t0 + std::chrono::hours(150));
    v = m::finish_tpm_enrollment(renew->second, tpm.evidence(renew->first, 42), policy,
                                 t0 + std::chrono::hours(150));
    BOOST_TEST(!v.accepted());
    BOOST_REQUIRE(v.mismatches.size() == 1U);
    BOOST_TEST(v.mismatches[0].pcr == 0U);

    // Another TPM cannot renew with the recorded AK: its quote does not
    // verify.
    m::simulated_tpm impostor;
    renew = m::begin_renewal(42, m::tpm2b_public(tpm.ak_public()), policy, t0);
    BOOST_REQUIRE(renew.ok());
    v = m::finish_tpm_enrollment(renew->second, impostor.evidence(renew->first, 42), policy, t0);
    BOOST_TEST(contains(v.failure, "signature does not verify"));
}

BOOST_AUTO_TEST_CASE(fresh_ak_cannot_skip_activation) {
    // The host swaps in another AK after begin: the credential was bound to
    // the first AK's name, so ActivateCredential fails in the TPM.
    m::simulated_tpm tpm;
    const m::registered_host host{5, m::host_kind::linux_host, m::ek_hash(tpm.ek_public())};
    m::pcr_policy policy;
    auto begun = m::begin_tpm_enrollment(host, m::tpm2b_public(tpm.ek_public()),
                                         m::tpm2b_public(tpm.ak_public()), policy, t0);
    BOOST_REQUIRE(begun.ok());
    tpm.new_attestation_key();
    BOOST_TEST(!tpm.activate(begun->first).ok());
}

BOOST_AUTO_TEST_CASE(renewal_timing) {
    const auto nb = t0;
    const auto na = t0 + std::chrono::hours(24 * 7);
    BOOST_TEST(!m::renewal_due(nb, na, nb + std::chrono::hours(24 * 4)));
    BOOST_TEST(m::renewal_due(nb, na, nb + std::chrono::hours(24 * 5)));
    BOOST_TEST(m::renewal_due(nb, na, na));
}

BOOST_AUTO_TEST_CASE(enrollment_windows) {
    const m::registered_host linux_host{3, m::host_kind::linux_host, {}};
    const std::vector<std::string> macs{"52:54:00:12:34:56"};
    const std::chrono::seconds hour = std::chrono::hours(1);

    // Requirement 6.3: never for an antikythera host.
    const m::registered_host ak_host{4, m::host_kind::antikythera, {}};
    BOOST_TEST(!m::open_enrollment_window(ak_host, macs, macs[0], hour, false, t0).ok());
    BOOST_TEST(!m::open_enrollment_window(linux_host, macs, macs[0], hour + std::chrono::seconds(1),
                                          false, t0)
                    .ok());
    BOOST_TEST(
        !m::open_enrollment_window(linux_host, macs, "52:54:00:12:34:57", hour, false, t0).ok());
    BOOST_TEST(
        !m::open_enrollment_window(linux_host, macs, "5254.0012.3456", hour, false, t0).ok());

    auto w = m::open_enrollment_window(linux_host, macs, "52-54-00-12-34-56", hour, false, t0);
    BOOST_REQUIRE_MESSAGE(w.ok(), w.error());
    auto key = m::simulated_tpm::new_p256();
    const auto csr = m::simulated_tpm::make_csr(m::host_common_name(3), key.get());
    auto v = m::check_window_enrollment(*w, "52:54:00:12:34:56", csr, t0 + std::chrono::minutes(5));
    BOOST_REQUIRE_MESSAGE(v.accepted(), v.failure);
    BOOST_TEST((v.trust_level == m::trust::window));

    BOOST_TEST(!m::check_window_enrollment(*w, "52:54:00:12:34:99", csr, t0).accepted());
    BOOST_TEST(contains(m::check_window_enrollment(*w, macs[0], csr, t0 + hour).failure, "closed"));
    auto used = *w;
    used.used = true;
    BOOST_TEST(
        contains(m::check_window_enrollment(used, macs[0], csr, t0).failure, "already used"));

    // With confirm_fingerprint: waits for the operator, then must match.
    auto confirm = m::open_enrollment_window(linux_host, macs, macs[0], hour, true, t0).value();
    v = m::check_window_enrollment(confirm, macs[0], csr, t0);
    BOOST_TEST(contains(v.failure, "waiting for the operator"));
    auto spki = m::check_csr(csr, m::host_common_name(3))->spki;
    BOOST_TEST(contains(v.failure, m::key_fingerprint(spki)));
    confirm.confirmed_fingerprint = std::string(64, '0');
    BOOST_TEST(contains(m::check_window_enrollment(confirm, macs[0], csr, t0).failure,
                        "not the one the operator confirmed"));
    confirm.confirmed_fingerprint = m::key_fingerprint(spki);
    BOOST_TEST(m::check_window_enrollment(confirm, macs[0], csr, t0).accepted());
}

BOOST_AUTO_TEST_CASE(csr_checks) {
    auto key = m::simulated_tpm::new_p256();
    const auto good = m::simulated_tpm::make_csr("kythira-metal-host-1", key.get());
    BOOST_TEST(m::check_csr(good, "kythira-metal-host-1").ok());
    BOOST_TEST(!m::check_csr(good + "junk", "kythira-metal-host-1").ok());
    BOOST_TEST(m::check_csr(good + "\n\n", "kythira-metal-host-1").ok());
    BOOST_TEST(!m::check_csr("not a csr", "kythira-metal-host-1").ok());
    BOOST_TEST(!m::check_csr(std::string(m::max_csr_pem + 1, 'A'), "x").ok());
    // A broken self-signature.
    auto broken = good;
    broken[broken.size() / 2] = broken[broken.size() / 2] == 'A' ? 'B' : 'A';
    BOOST_TEST(!m::check_csr(broken, "kythira-metal-host-1").ok());
    // RSA 1024 is refused.
    t2::pkey_ptr small(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(1024)));
    BOOST_TEST(
        contains(m::check_csr(m::simulated_tpm::make_csr("kythira-metal-host-1", small.get()),
                              "kythira-metal-host-1")
                     .error(),
                 "2048"));
}

namespace {

auto uri_sans(const std::string& pem) -> std::vector<std::string> {
    std::unique_ptr<BIO, m::detail::bio_free> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    BOOST_REQUIRE(cert != nullptr);
    std::vector<std::string> out;
    auto* names =
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    for (int i = 0; names != nullptr && i < sk_GENERAL_NAME_num(names); ++i) {
        const GENERAL_NAME* n = sk_GENERAL_NAME_value(names, i);
        if (n->type == GEN_URI) {
            out.emplace_back(
                reinterpret_cast<const char*>(
                    ASN1_STRING_get0_data(n->d.uniformResourceIdentifier)),
                static_cast<std::size_t>(ASN1_STRING_length(n->d.uniformResourceIdentifier)));
        }
    }
    GENERAL_NAMES_free(names);
    const auto* nb = X509_get0_notBefore(cert);
    const auto* na = X509_get0_notAfter(cert);
    int days = 0;
    int secs = 0;
    ASN1_TIME_diff(&days, &secs, nb, na);
    BOOST_TEST(days * 86400 + secs <= 7 * 86400);
    X509_free(cert);
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(issuer_names_the_host) {
    raft::testing::certificate_authority ca;
    // The swtpm CSR, signed inside the TPM.
    auto pem = m::issue_host_certificate(
        ca, {7, m::host_kind::antikythera, std::string(sw::csr_pem), m::host_certificate_validity});
    BOOST_TEST(pem.private_key_pem.empty());
    BOOST_TEST((uri_sans(pem.certificate_pem) ==
                std::vector<std::string>{"urn:kythira:metal:host:7", "urn:antikythera:server:7"}));
    pem = m::issue_host_certificate(ca, {7, m::host_kind::linux_host, std::string(sw::csr_pem)});
    BOOST_TEST(
        (uri_sans(pem.certificate_pem) == std::vector<std::string>{"urn:kythira:metal:host:7"}));

    BOOST_CHECK_THROW((void)m::issue_host_certificate(
                          ca, {8, m::host_kind::linux_host, std::string(sw::csr_pem)}),
                      std::invalid_argument);
    BOOST_CHECK_THROW((void)m::issue_host_certificate(
                          ca, {7, m::host_kind::linux_host, std::string(sw::csr_pem),
                               m::host_certificate_validity + std::chrono::seconds(1)}),
                      std::invalid_argument);
}

// ---- task 19b: S3 service VMs --------------------------------------------------

// Requirement 17.5: an S3 service VM enrolls through hull's proxy to its
// host's TPM, with its own AK, under the host's pinned firmware PCRs, its
// image and provisioning PCRs and PCR 13 for the service VM image; its
// certificate names the host and the service only; it renews; and a
// different service VM image, a host CSR or a khold VM is refused.
BOOST_AUTO_TEST_CASE(an_s3_service_vm_enrolls_through_the_hosts_tpm) {
    m::simulated_tpm tpm;
    tpm.extend(0, t2::bytes{'f', 'w'});
    tpm.extend(7, t2::bytes{'s', 'b'});
    tpm.extend(m::image_pcr, t2::bytes{'h', 'u', 'l', 'l'});
    tpm.extend(m::extra_files_pcr, t2::bytes{'h', 'e', 'l', 'm'});
    tpm.extend(m::extra_files_pcr, t2::bytes{'s', '3', 'v', 'm'});
    const t2::bytes provisioning{'s', 'e', 'r', 'v', 'i', 'c', 'e', '-', 'v', 'm'};
    tpm.extend(m::provisioning_pcr, provisioning);

    // The host enrolls first and pins its firmware.
    const m::registered_host host{42, m::host_kind::antikythera, m::ek_hash(tpm.ek_public())};
    m::pcr_policy policy;
    policy.image[m::image_pcr] = tpm.pcr(m::image_pcr);
    policy.provisioning = m::provisioning_pcr_value(provisioning);
    BOOST_TEST(!m::service_vm_policy(policy, tpm.pcr(m::extra_files_pcr)).ok());  // not pinned
    auto begun = m::begin_tpm_enrollment(host, m::tpm2b_public(tpm.ek_public()),
                                         m::tpm2b_public(tpm.ak_public()), policy, t0);
    BOOST_REQUIRE(begun.ok());
    auto v = m::finish_tpm_enrollment(begun->second, tpm.evidence(begun->first, 42), policy, t0);
    BOOST_REQUIRE_MESSAGE(v.accepted(), v.failure);
    policy.pinned = v.newly_pinned;

    // The service VM's policy adds PCR 13 and pins nothing.
    auto vm_policy = m::service_vm_policy(policy, tpm.pcr(m::extra_files_pcr));
    BOOST_REQUIRE_MESSAGE(vm_policy.ok(), vm_policy.error());
    BOOST_TEST(vm_policy->pin_on_first_boot.empty());
    BOOST_TEST((vm_policy->selection() == std::vector<unsigned>{0, 2, 7, 11, 13, 15}));
    BOOST_TEST(!m::service_vm_policy(policy, t2::bytes(31, 0)).ok());

    // Its own AK, the host's EK.
    tpm.new_attestation_key();
    const auto vm_ak = m::tpm2b_public(tpm.ak_public());
    BOOST_TEST(contains(m::begin_service_vm_enrollment(
                            host, "khold", m::tpm2b_public(tpm.ek_public()), vm_ak, *vm_policy, t0)
                            .error(),
                        "cert_request"));
    BOOST_TEST(contains(m::begin_service_vm_enrollment(
                            host, "s3_storage", m::tpm2b_public(tpm.ek_public()), vm_ak, policy, t0)
                            .error(),
                        "must not pin"));
    begun = m::begin_service_vm_enrollment(host, "s3_storage", m::tpm2b_public(tpm.ek_public()),
                                           vm_ak, *vm_policy, t0);
    BOOST_REQUIRE_MESSAGE(begun.ok(), begun.error());
    BOOST_TEST(begun->second.service == "s3_storage");

    // A CSR naming the host is refused: a service VM never gets the
    // host's name.
    auto as_host = tpm.evidence(begun->first, 42);
    BOOST_TEST(!m::finish_tpm_enrollment(begun->second, as_host, *vm_policy, t0).accepted());
    v = m::finish_tpm_enrollment(begun->second, tpm.evidence(begun->first, 42, "s3_storage"),
                                 *vm_policy, t0);
    BOOST_REQUIRE_MESSAGE(v.accepted(), v.failure);
    BOOST_TEST(v.newly_pinned.empty());

    // The certificate names the host and the service, nothing else.
    raft::testing::certificate_authority ca;
    auto pem = m::issue_host_certificate(
        ca, {.host_id = 42,
             .kind = m::host_kind::antikythera,
             .csr_pem = tpm.evidence(begun->first, 42, "s3_storage").csr_pem,
             .validity = m::host_certificate_validity,
             .service = "s3_storage"});
    BOOST_TEST((uri_sans(pem.certificate_pem) ==
                std::vector<std::string>{"urn:kythira:metal:host:42:service:s3_storage"}));
    BOOST_CHECK_THROW((void)m::issue_host_certificate(ca, {.host_id = 42,
                                                           .kind = m::host_kind::antikythera,
                                                           .csr_pem = as_host.csr_pem,
                                                           .validity = m::host_certificate_validity,
                                                           .service = "s3_storage"}),
                      std::invalid_argument);
    BOOST_CHECK_THROW((void)m::issue_host_certificate(
                          ca, {.host_id = 42,
                               .kind = m::host_kind::antikythera,
                               .csr_pem = tpm.evidence(begun->first, 42, "s3_storage").csr_pem,
                               .validity = m::host_certificate_validity,
                               .service = {}}),
                      std::invalid_argument);

    // It renews with its recorded AK, like a host.
    auto renew = m::begin_renewal(42, v.ak_public, *vm_policy, t0 + std::chrono::hours(120),
                                  t2::os_random, "s3_storage");
    BOOST_REQUIRE(renew.ok());
    v = m::finish_tpm_enrollment(renew->second, tpm.evidence(renew->first, 42, "s3_storage"),
                                 *vm_policy, t0 + std::chrono::hours(120));
    BOOST_REQUIRE_MESSAGE(v.accepted(), v.failure);

    // Another service VM image: PCR 13 no longer matches.
    tpm.extend(m::extra_files_pcr, t2::bytes{'e', 'v', 'i', 'l'});
    renew = m::begin_renewal(42, v.ak_public, *vm_policy, t0 + std::chrono::hours(130),
                             t2::os_random, "s3_storage");
    v = m::finish_tpm_enrollment(renew->second, tpm.evidence(renew->first, 42, "s3_storage"),
                                 *vm_policy, t0 + std::chrono::hours(130));
    BOOST_TEST(!v.accepted());
    BOOST_REQUIRE(v.mismatches.size() == 1U);
    BOOST_TEST(v.mismatches[0].pcr == m::extra_files_pcr);
}

// The JSON wire names the service, and refuses one that does not enroll
// here.
BOOST_AUTO_TEST_CASE(the_wire_names_the_service) {
    const m::begin_request b{
        .host_id = 9, .ek_public = {1, 2}, .ak_public = {3, 4}, .service = "s3_storage"};
    auto d = m::decode_begin_request(m::encode_begin_request(b));
    BOOST_REQUIRE_MESSAGE(d.ok(), d.error());
    BOOST_TEST(d->service == "s3_storage");
    BOOST_TEST(
        m::decode_begin_request(m::encode_begin_request({9, {1}, {2}, {}}))->service.empty());
    BOOST_TEST(!m::decode_begin_request(R"({"host_id":9,"ek_public":"AQ==","ak_public":"Ag==",)"
                                        R"("service":"khold"})")
                    .ok());
    m::tpm_evidence e;
    e.quote_attest = {1};
    e.quote_signature = {1};
    e.key_public = {1};
    e.certify_attest = {1};
    e.certify_signature = {1};
    e.csr_pem = "x";
    auto f = m::decode_finish_request(m::encode_finish_request(9, e, "s3_storage"));
    BOOST_REQUIRE_MESSAGE(f.ok(), f.error());
    BOOST_TEST(f->service == "s3_storage");
}

namespace {

/// A registry with a boot node, a hull image and a storage vm_host running
/// a khold and an S3 service VM.
struct service_vm_world {
    m::local_registry registry;
    std::int64_t now = 1'000'000;
    std::uint64_t id = 0;

    service_vm_world() {
        put(m::put_boot_node_command{
            .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "boot.lan"});
        const auto image = put(m::put_image_command{.name = "hull-1",
                                                    .role = m::host_role::vm_host,
                                                    .kind = m::host_kind::antikythera,
                                                    .s3_bucket = "images",
                                                    .s3_key = "hull-1.efi",
                                                    .digest = m::bytes(32, 9),
                                                    .pcr11 = m::bytes(32, 0x11)})
                               .id;
        m::register_host_command c;
        c.cls = m::host_class::storage;
        c.role = m::host_role::vm_host;
        c.kind = m::host_kind::antikythera;
        c.identity = {.ek_hash = m::bytes(32, 7), .macs = {"02:00:00:00:0e:09"}, .serial = "R740"};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        c.image_id = image;
        c.layout = {.vms = {{.service = m::service_kind::khold,
                             .drives = {"A"},
                             .cpus = "8",
                             .memory_mib = 4096,
                             .net = "vf 0000:41:00.0/3"},
                            {.service = m::service_kind::s3_storage,
                             .drives = {"B"},
                             .cpus = "9",
                             .memory_mib = 4096,
                             .net = "vf 0000:41:00.0/4"}},
                    .mixed = false};
        id = put(c).id;
    }

    auto put(m::registry_operation op) -> m::registry_result {
        auto r = registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        return *r;
    }

    auto move(m::host_state from, m::host_state to, std::string serial = {}, m::bytes pcr15 = {})
        -> void {
        m::transition_command t{.host_id = id, .from = from, .to = to, .reason = "test"};
        if (!serial.empty()) {
            t.certificate_serial = std::move(serial);
            t.pinned_pcrs = {{0, m::bytes(32, 0)}, {2, m::bytes(32, 2)}, {7, m::bytes(32, 7)}};
            t.provisioning_pcr = std::move(pcr15);
        }
        put(t);
    }

    [[nodiscard]] auto host() -> m::host_record {
        m::host_record h;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { h = *sm.host(id); }));
        return h;
    }

    auto policy(m::service_kind s) -> t2::decoded<m::pcr_policy> {
        std::optional<t2::decoded<m::pcr_policy>> out;
        BOOST_TEST_REQUIRE(registry.read([&](const m::registry_state_machine<>& sm) {
            out = m::service_vm_pcr_policy(sm, id, s, m::bytes(32, 0x13));
        }));
        return *out;
    }
};

}  // namespace

// Requirements 8.5, 17.5: the registry admits an S3 service VM only once
// its host has enrolled in this boot and runs one, never a khold VM, and
// builds its policy from the host's image, pins and the PCR 15 the host
// attested in this boot (task 16).
BOOST_AUTO_TEST_CASE(the_registry_admits_a_service_vm_after_its_host) {
    using enum m::host_state;
    service_vm_world w;
    BOOST_TEST(contains(w.policy(m::service_kind::s3_storage).error(), "has not enrolled"));
    w.move(registered, discovered);
    w.move(discovered, booting);
    w.move(booting, enrolling);
    // While the host itself enrolls, its service VMs may not: the PCRs
    // cannot tell them apart, the order does.
    BOOST_TEST(contains(w.policy(m::service_kind::s3_storage).error(), "has not enrolled"));
    w.move(enrolling, checking, "0a", m::bytes(32, 0x15));
    BOOST_TEST((w.host().provisioning_pcr == m::bytes(32, 0x15)));
    auto p = w.policy(m::service_kind::s3_storage);
    BOOST_REQUIRE_MESSAGE(p.ok(), p.error());
    BOOST_TEST((p->image.at(m::image_pcr) == m::bytes(32, 0x11)));
    BOOST_TEST((p->image.at(m::extra_files_pcr) == m::bytes(32, 0x13)));
    BOOST_TEST(p->pinned.size() == 3U);
    BOOST_TEST((p->provisioning == m::bytes(32, 0x15)));
    BOOST_TEST(contains(w.policy(m::service_kind::khold).error(), "cert_request"));

    // A layout without S3 admits no S3 VM.
    m::host_record h;
    BOOST_TEST_REQUIRE(
        w.registry.read([&](const m::registry_state_machine<>& sm) { h = *sm.host(w.id); }));
    h.layout.vms.pop_back();
    BOOST_TEST(contains(m::service_vm_enrollment_fault(h, m::service_kind::s3_storage).value_or(""),
                        "runs no s3_storage"));
    BOOST_TEST(m::service_vm_registered_host(h).ek_hash == m::bytes(32, 7));
}

// Task 16: an antikythera host boots from the AKPV frame its helm builds,
// never from metal's text file. With helm on a card its quote is the
// card's secure element's and covers no PCR 15; with helm's keys in the
// host's TPM the quote takes PCR 15 as hull-init measured it.
BOOST_AUTO_TEST_CASE(an_antikythera_hosts_policy_never_expects_metals_file_in_pcr15) {
    using enum m::host_state;
    service_vm_world w;
    w.move(registered, discovered);
    w.move(discovered, booting);
    auto policy = [&] {
        std::optional<t2::decoded<m::pcr_policy>> out;
        BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
            out = m::enrollment_policy(sm, *sm.host(w.id));
        }));
        return *out;
    };
    auto card = policy();
    BOOST_REQUIRE_MESSAGE(card.ok(), card.error());
    BOOST_TEST(!card->provisioning.has_value());
    BOOST_TEST(!card->attest_provisioning);
    const auto card_pcrs = card->selection();
    BOOST_TEST((std::ranges::find(card_pcrs, m::provisioning_pcr) == card_pcrs.end()));

    service_vm_world kvm;
    kvm.put(m::update_host_command{.host_id = kvm.id, .custody = m::key_custody::tpm});
    kvm.move(registered, discovered);
    kvm.move(discovered, booting);
    BOOST_TEST_REQUIRE(kvm.registry.read([&](const m::registry_state_machine<>& sm) {
        BOOST_TEST(
            contains(m::enrollment_policy(sm, *sm.host(kvm.id)).error(), "records no PCR 13"));
    }));

    m::pcr_policy hosted;
    hosted.image[m::image_pcr] = m::bytes(32, 0x11);
    hosted.attest_provisioning = true;
    BOOST_TEST(hosted.fault().empty());
    const auto hosted_pcrs = hosted.selection();
    BOOST_TEST((std::ranges::find(hosted_pcrs, m::provisioning_pcr) != hosted_pcrs.end()));
    hosted.provisioning = m::bytes(32, 0x15);
    BOOST_TEST(contains(hosted.fault(), "takes it as the host measured it"));
}
