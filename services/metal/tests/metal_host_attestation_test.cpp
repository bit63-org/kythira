// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 7a, Requirements 6.1-6.5: a role image's half of enrollment
// spoken to the TPM itself (host_attestation.hpp). Command framing byte
// for byte, and a CSR signed by an outside signer. The `swtpm` suite
// enrolls swtpm through the data layer's own begin and finish
// (enrollment_service.hpp) and renews with the keys made again from
// their unique values (`metal_host_attestation_swtpm`, registered only
// where swtpm is installed).

#define BOOST_TEST_MODULE metal_host_attestation_test
#include <boost/test/unit_test.hpp>

#include "metal_swtpm.hpp"

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/enrollment_service.hpp>
#include <kythira/metal/host_attestation.hpp>
#include <kythira/metal/host_checks_wire.hpp>
#include <kythira/metal/image_checks.hpp>
#include <kythira/metal/image_init.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>
#include <raft/certificate_authority.hpp>
#include <raft/certificate_serial_x509.hpp>

#include <boost/json.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace ht = kythira::metal::host_tpm;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace kythira::metal

namespace {

auto u32_at(const t2::bytes& b, std::size_t at) -> std::uint32_t {
    return (std::uint32_t{b.at(at)} << 24U) | (std::uint32_t{b.at(at + 1)} << 16U) |
           (std::uint32_t{b.at(at + 2)} << 8U) | b.at(at + 3);
}

auto u16_at(const t2::bytes& b, std::size_t at) -> std::uint16_t {
    return static_cast<std::uint16_t>((b.at(at) << 8U) | b.at(at + 1));
}

auto unique(std::uint8_t fill) -> t2::bytes {
    return t2::bytes(32, fill);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(framing)

// Each command's size field is its length, and the authorization areas
// are as long as they say: one password (9 bytes), two (18), or a
// password and a policy session with a 32-byte nonce (9 + 41).
BOOST_AUTO_TEST_CASE(commands_carry_their_sizes_and_sessions) {
    const t2::bytes nonce(32, 7);
    const t2::bytes id_object = {0, 2, 1, 2};
    const t2::bytes secret_in = {0, 1, 9};
    const auto activate = ht::activate_credential_command(0x80000001, 0x80000002, 0x03000000, nonce,
                                                          id_object, secret_in);
    BOOST_TEST(u32_at(activate, 2) == activate.size());
    BOOST_TEST(u32_at(activate, 6) == ht::cc::activate_credential);
    BOOST_TEST(u32_at(activate, 10) == 0x80000001U);
    BOOST_TEST(u32_at(activate, 14) == 0x80000002U);
    BOOST_TEST(u32_at(activate, 18) == 50U);
    BOOST_TEST(u32_at(activate, 22 + 9) == 0x03000000U);
    // The challenge's TPM2Bs go in as they came, size prefixes included.
    BOOST_TEST(activate.size() == 22U + 50U + 4U + 3U);

    const auto certify = ht::certify_command(0x80000003, 0x80000001);
    BOOST_TEST(u32_at(certify, 2) == certify.size());
    BOOST_TEST(u32_at(certify, 18) == 18U);

    const auto quote = ht::quote_command(0x80000001, nonce, {0, 2, 7, 11, 15});
    BOOST_TEST(u32_at(quote, 2) == quote.size());
    BOOST_TEST(u32_at(quote, 14) == 9U);
    // PCRs 0, 2, 7 | 11 | 15 in the selection's three bytes.
    BOOST_TEST(quote.at(quote.size() - 3) == 0x85U);
    BOOST_TEST(quote.at(quote.size() - 2) == 0x88U);
    BOOST_TEST(quote.at(quote.size() - 1) == 0x00U);

    const auto session = ht::start_policy_session_command(nonce);
    BOOST_TEST(u16_at(session, 0) == ht::st_no_sessions);
    BOOST_TEST(u32_at(session, 2) == session.size());
    BOOST_TEST(session.at(session.size() - 5) == ht::session_policy);

    const auto secret = ht::policy_secret_command(0x03000000);
    BOOST_TEST(u32_at(secret, 10) == ht::rh_endorsement);
    BOOST_TEST(u32_at(secret, 14) == 0x03000000U);

    const auto sign = ht::sign_command(0x80000003, t2::bytes(32, 1));
    BOOST_TEST(u32_at(sign, 2) == sign.size());
    BOOST_TEST(u16_at(sign, sign.size() - 8) == ht::st_hashcheck);
}

// The keys' templates carry exactly the attributes enrollment checks, and
// their unique value: the same value, the same template.
BOOST_AUTO_TEST_CASE(key_templates_match_what_enrollment_requires) {
    const auto ak = ht::attestation_key_template(unique(1));
    BOOST_TEST(ak.attributes == m::ak_attributes);
    BOOST_TEST(ak.scheme == t2::alg::ecdsa);
    BOOST_TEST(ak.scheme_hash == t2::alg::sha256);
    const auto tls = ht::tls_key_template(unique(2));
    BOOST_TEST(tls.attributes == m::tls_key_attributes);
    BOOST_TEST(tls.scheme == t2::alg::null);
    BOOST_TEST(ht::tls_key_template(unique(2)).marshaled == tls.marshaled);
    BOOST_TEST(ht::tls_key_template(unique(3)).marshaled != tls.marshaled);
}

// A failed response names the command and its code.
BOOST_AUTO_TEST_CASE(a_refused_command_names_its_response_code) {
    const t2::bytes refused = {0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x8E};
    auto r = ht::parse_activate_credential_response(refused);
    BOOST_TEST_REQUIRE(!r.ok());
    BOOST_TEST(r.error() == "TPM2_ActivateCredential: response code 0x0000098e");
    BOOST_TEST(!ht::parse_attest_response(refused, "TPM2_Quote").ok());
    BOOST_TEST(!ht::parse_sign_response(t2::bytes{0x80, 0x02, 0, 0, 0, 9}).ok());
}

// The CSR the TPM signs: its body hashed, the signer's DER ECDSA
// signature attached, and the result one the data layer's CSR check
// accepts for the key.
BOOST_AUTO_TEST_CASE(a_csr_signed_outside_openssl_verifies) {
    t2::pkey_ptr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    BOOST_TEST_REQUIRE(static_cast<bool>(key));
    const auto pub = m::ecc_public_area(key.get(), m::tls_key_attributes);
    int calls = 0;
    auto csr = ht::tpm_signed_csr("kythira-metal-host-7", pub, [&](const t2::bytes& digest) {
        ++calls;
        BOOST_TEST(digest.size() == 32U);
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new(key.get(), nullptr), &EVP_PKEY_CTX_free);
        std::size_t n = 80;
        t2::bytes der(n);
        if (!ctx || EVP_PKEY_sign_init(ctx.get()) != 1 ||
            EVP_PKEY_sign(ctx.get(), der.data(), &n, digest.data(), digest.size()) != 1) {
            return t2::decoded<t2::bytes>::fail("sign");
        }
        der.resize(n);
        return t2::decoded<t2::bytes>(der);
    });
    BOOST_TEST_REQUIRE(csr.ok(), (csr.ok() ? "" : csr.error()));
    BOOST_TEST(calls == 1);
    BOOST_TEST(csr->starts_with("-----BEGIN CERTIFICATE REQUEST-----"));

    // A signer that fails fails the CSR, naming why.
    auto refused = ht::tpm_signed_csr("kythira-metal-host-7", pub, [](const t2::bytes&) {
        return t2::decoded<t2::bytes>::fail("TPM2_Sign: response code 0x00000101");
    });
    BOOST_TEST_REQUIRE(!refused.ok());
    BOOST_TEST(refused.error() == "TPM2_Sign: response code 0x00000101");
}

// A role image's file as boot_layer.hpp renders it, service-VM lines and
// all; and the faults a strict reader refuses.
BOOST_AUTO_TEST_CASE(a_role_images_provisioning_file_is_read_strictly) {
    namespace init = kythira::metal::image_init;
    const std::string file =
        "kythira-metal-provisioning 1\nhost_id 7\nrole vm_host\nkind antikythera\nimage 3\n"
        "boot 41\nboot_node bn-1\nboot_url https://bn-1.lan:8471\n"
        "service-vm s3_storage cpus 0-7 mem 16384M drives nvme0,nvme1 net vf0\n";
    BOOST_TEST((init::provisioning_kind_of(file) == init::provisioning_kind::host));
    auto p = init::parse_host_provisioning(file);
    BOOST_TEST_REQUIRE(p.ok(), (p.ok() ? "" : p.error()));
    BOOST_TEST(p->host_id == 7U);
    BOOST_TEST(p->role == "vm_host");
    BOOST_TEST(p->kind == "antikythera");
    BOOST_TEST(p->image == 3U);
    BOOST_TEST(p->boot == 41U);
    BOOST_TEST(p->boot_url == "https://bn-1.lan:8471");
    BOOST_TEST(p->service_vm_lines.size() == 1U);
    BOOST_TEST(p->wipe_token.empty());

    const auto refused = [&](std::string text, std::string_view why) {
        auto r = init::parse_host_provisioning(text);
        BOOST_TEST_REQUIRE(!r.ok(), text);
        BOOST_TEST(r.error().find(why) != std::string::npos, r.error());
    };
    refused(file.substr(0, file.size() - 1), "newline");
    refused("kythira-metal-discovery 1\nmac 02:00:00:00:0a:01\n", "not a role image");
    refused(file + "host_id 8\n", "given twice");
    refused(file + "colour blue\n", "unknown key");
    std::string no_id = file;
    no_id.replace(no_id.find("host_id 7"), 9, "host_id x");
    refused(no_id, "not a number");
    std::string missing = file;
    missing.erase(missing.find("image 3\n"), 8);
    refused(missing, "lacks image");
    std::string zero = file;
    zero.replace(zero.find("host_id 7"), 9, "host_id 0");
    refused(zero, "names no host");
    BOOST_TEST((init::provisioning_kind_of("hello\n") == init::provisioning_kind::unknown));
}

// Task 7c-2: what makes an image a service VM image, and the host's line
// for its service that it must find before it enrolls.
BOOST_AUTO_TEST_CASE(a_service_vm_reads_its_marker_and_its_hosts_line) {
    namespace init = kythira::metal::image_init;
    auto s = init::parse_service_vm_marker("s3_storage\n");
    BOOST_TEST_REQUIRE(s.ok());
    BOOST_TEST(*s == "s3_storage");
    // khold's VM runs here too (khold task 32), enrolled through helm.
    auto k = init::parse_service_vm_marker("khold\n");
    BOOST_TEST_REQUIRE(k.ok());
    BOOST_TEST(*k == "khold");
    for (const auto* bad : {"s3_storage", "khold", "vm_host\n", "s3_storage\n\n", "\n", ""}) {
        BOOST_TEST(!init::parse_service_vm_marker(bad).ok(), bad);
    }
    const std::string file =
        "kythira-metal-provisioning 1\nhost_id 7\nrole vm_host\nkind antikythera\nimage 2\n"
        "boot 9\nboot_node bn-1\nboot_url https://boot.lan:8471\n"
        "service-vm khold cpus 8-9 mem 4096M drives D1 net vf 0000:41:00.0/1\n"
        "service-vm s3_storage cpus 10-11 mem 4096M drives D2 net vf 0000:41:00.0/2\n";
    auto p = init::parse_host_provisioning(file);
    BOOST_TEST_REQUIRE(p.ok(), (p.ok() ? "" : p.error()));
    auto line = init::service_vm_line(*p, "s3_storage");
    BOOST_TEST_REQUIRE(line.ok());
    BOOST_TEST(*line ==
               "service-vm s3_storage cpus 10-11 mem 4096M drives D2 net vf 0000:41:00.0/2");
    auto without = *p;
    without.service_vm_lines.pop_back();
    BOOST_TEST(!init::service_vm_line(without, "s3_storage").ok());
}

BOOST_AUTO_TEST_SUITE_END()

// ---- against swtpm -------------------------------------------------------------

namespace {

using enum m::host_state;

/// A registry with one boot node and an image whose PCR 11 is what swtpm
/// holds, and a registered host whose EK is swtpm's: the data layer the
/// host's TPM enrolls with.
struct world {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::workflow_config cfg;
    std::unique_ptr<m::workflow_engine> engine =
        std::make_unique<m::workflow_engine>(registry, cfg);
    m::boot_agent boot{"bn-1", registry, drivers.lookup()};
    m::simulated_environment env{fleet, registry};
    raft::testing::certificate_authority ca;
    m::host_certificate_issuer issuer = m::ca_issuer(ca);
    std::int64_t now = 1'000'000;
    std::uint64_t image = 0;
    std::uint64_t hull_image = 0;

    explicit world(const t2::bytes& pcr11, const t2::bytes& pcr13 = {}) {
        env.play_enrollment = false;
        env.play_checks = false;
        put(m::put_boot_node_command{
            .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "bn-1.lan:8471"});
        image = put(m::put_image_command{.name = "khold-1",
                                         .role = m::host_role::khold,
                                         .s3_bucket = "images",
                                         .s3_key = "khold-1.efi",
                                         .digest = m::bytes(32, 9),
                                         .pcr11 = pcr11})
                    .id;
        if (!pcr13.empty()) {
            hull_image = put(m::put_image_command{.name = "hull-1",
                                                  .role = m::host_role::vm_host,
                                                  .kind = m::host_kind::antikythera,
                                                  .s3_bucket = "images",
                                                  .s3_key = "hull-1.efi",
                                                  .digest = m::bytes(32, 8),
                                                  .pcr11 = pcr11,
                                                  .pcr13 = pcr13})
                             .id;
        }
    }

    /// A storage vm_host with an S3 service VM (task 7c-2).
    auto add_vm_host(const t2::public_area& ek) -> std::uint64_t {
        m::register_host_command c;
        c.role = m::host_role::vm_host;
        c.kind = m::host_kind::antikythera;
        c.identity = {.ek_hash = m::ek_hash(ek), .macs = {"02:00:00:00:0c:02"}, .serial = "SN-2"};
        c.power.driver = m::power_driver::simulated;
        c.image_id = hull_image;
        c.boot_node = "bn-1";
        c.layout = {.vms = {{.service = m::service_kind::s3_storage,
                             .drives = {"D2"},
                             .cpus = "10-11",
                             .memory_mib = 4096,
                             .net = "vf 0000:41:00.0/2"}},
                    .mixed = false};
        return put(c).id;
    }

    auto put(m::registry_operation op) -> m::registry_result {
        const auto r =
            registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        return *r;
    }

    auto add_host(const t2::public_area& ek) -> std::uint64_t {
        m::register_host_command c;
        c.role = m::host_role::khold;
        c.identity = {.ek_hash = m::ek_hash(ek), .macs = {"02:00:00:00:0c:01"}, .serial = "SN-1"};
        c.power.driver = m::power_driver::simulated;
        c.image_id = image;
        c.boot_node = "bn-1";
        return put(c).id;
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    /// Runs the leader's passes until `id` is booting its role image;
    /// returns the provisioning file its boot node serves it.
    auto boot_role(std::uint64_t id) -> std::string {
        put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service});
        for (int i = 0; i < 300 && host(id).state != booting; ++i) {
            now += 1000;
            (void)engine->tick(now);
            (void)boot.tick(now);
            (void)env.tick(now);
        }
        BOOST_TEST_REQUIRE(host(id).state == booting);
        std::string file;
        BOOST_TEST_REQUIRE(registry.read([&](const m::registry_state_machine<>& sm) {
            const auto* h = sm.host(id);
            file = m::provisioning_file(*h, *sm.boot_node(h->boot_node));
        }));
        return file;
    }
};

auto field(const std::string& reply, std::string_view key) -> std::string {
    return std::string(boost::json::parse(reply).as_object().at(key).as_string());
}

}  // namespace

BOOST_AUTO_TEST_SUITE(swtpm_suite, *boost::unit_test::disabled())

// swtpm boots "a role image" (PCR 11 extended), measures its provisioning
// file into PCR 15 and enrolls through the data layer's begin and finish:
// ActivateCredential, the quote, the certify and the CSR all made in the
// TPM and all accepted. Then a renewal with the AK and TLS key made again
// from their unique values, as a later process on the host would.
BOOST_AUTO_TEST_CASE(a_real_tpm_enrolls_and_renews_through_the_data_layer) {
    kythira::metal::testing::swtpm tpm;
    auto t = ht::retrying(tpm.transport());
    BOOST_TEST_REQUIRE(
        ht::extend(t, m::image_pcr, t2::digest(t2::alg::sha256, t2::bytes{'u', 'k', 'i'})).ok());
    auto pcr11 = ht::read_pcr(t, m::image_pcr);
    BOOST_TEST_REQUIRE(pcr11.ok());
    world w(*pcr11);
    auto ek = ht::endorsement_key(t);
    BOOST_TEST_REQUIRE(ek.ok());
    const auto id = w.add_host(*ek);
    const auto file = w.boot_role(id);
    BOOST_TEST_REQUIRE(m::image_init::measure_provisioning(t, file).ok());

    auto keys = ht::load_enrollment_keys(t);
    BOOST_TEST_REQUIRE(keys.ok(), (keys.ok() ? "" : keys.error()));
    BOOST_TEST(m::ek_hash(keys->ek.public_area) == m::ek_hash(*ek));

    const auto begun = m::accept_enroll_begin(
        w.registry,
        m::encode_begin_request({.host_id = id,
                                 .ek_public = m::tpm2b_public(keys->ek.public_area),
                                 .ak_public = m::tpm2b_public(keys->ak.public_area),
                                 .service = {}}),
        "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(begun.status == 200U, begun.body);
    auto challenge = m::decode_challenge(begun.body);
    BOOST_TEST_REQUIRE(challenge.ok());
    auto e = ht::evidence(t, *keys, *challenge, m::host_common_name(id));
    BOOST_TEST_REQUIRE(e.ok(), (e.ok() ? "" : e.error()));
    const auto finished = m::accept_enroll_finish(
        w.registry, w.issuer, m::encode_finish_request(id, *e), "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(finished.status == 200U, finished.body);
    BOOST_TEST(field(finished.body, "certificate").starts_with("-----BEGIN CERTIFICATE-----"));
    const auto h = w.host(id);
    BOOST_TEST(h.state == checking);
    BOOST_TEST((h.ak_public == m::tpm2b_public(keys->ak.public_area)));
    BOOST_TEST(h.pinned_pcrs.size() == 3U);
    auto serial = raft::testing::serial_from_certificate_pem(field(finished.body, "certificate"));
    BOOST_TEST_REQUIRE(serial.has_value());

    // A later process: the same unique values give the same keys.
    ht::unload(t, *keys);
    auto again = ht::load_enrollment_keys(t, keys->ak_unique, keys->tls_unique);
    BOOST_TEST_REQUIRE(again.ok(), (again.ok() ? "" : again.error()));
    BOOST_TEST(again->ak.public_area.marshaled == keys->ak.public_area.marshaled);
    BOOST_TEST(again->tls.public_area.marshaled == keys->tls.public_area.marshaled);
    const m::renewal_caller caller{.host_id = id, .serial_hex = serial->to_hex()};
    const std::string renew_begin = R"({"host_id":)" + std::to_string(id) + "}";
    const auto renewal = m::accept_renew_begin(w.registry, renew_begin, caller, ++w.now);
    BOOST_TEST_REQUIRE(renewal.status == 200U, renewal.body);
    auto rc = m::decode_challenge(renewal.body);
    BOOST_TEST_REQUIRE(rc.ok());
    BOOST_TEST(rc->id_object.empty());
    auto re = ht::evidence(t, *again, *rc, m::host_common_name(id));
    BOOST_TEST_REQUIRE(re.ok(), (re.ok() ? "" : re.error()));
    BOOST_TEST(re->credential.empty());
    const auto renewed = m::accept_renew_finish(w.registry, w.issuer,
                                                m::encode_finish_request(id, *re), caller, ++w.now);
    BOOST_TEST_REQUIRE(renewed.status == 200U, renewed.body);

    // Another boot's provisioning file in PCR 15: a genuine quote of an
    // unexpected boot, cordoned at renewal with PCR 15 named.
    BOOST_TEST_REQUIRE(
        ht::extend(t, m::provisioning_pcr, t2::digest(t2::alg::sha256, t2::bytes{'x'})).ok());
    auto next_serial =
        raft::testing::serial_from_certificate_pem(field(renewed.body, "certificate"));
    BOOST_TEST_REQUIRE(next_serial.has_value());
    const m::renewal_caller renewed_caller{.host_id = id, .serial_hex = next_serial->to_hex()};
    const auto third = m::accept_renew_begin(w.registry, renew_begin, renewed_caller, ++w.now);
    BOOST_TEST_REQUIRE(third.status == 200U, third.body);
    auto tc = m::decode_challenge(third.body);
    BOOST_TEST_REQUIRE(tc.ok());
    auto te = ht::evidence(t, *again, *tc, m::host_common_name(id));
    BOOST_TEST_REQUIRE(te.ok());
    const auto refused = m::accept_renew_finish(
        w.registry, w.issuer, m::encode_finish_request(id, *te), renewed_caller, ++w.now);
    BOOST_TEST(refused.status != 200U, refused.body);
    BOOST_TEST(refused.body.find("15") != std::string::npos, refused.body);
}

// The role image's own steps (image_init.hpp `enroll_host`) through a
// boot node played by the data layer's handlers: the first begin finds
// the boot node down (503) and waits 2 s, the second goes through, and
// the certificate and the keys' unique values come back.
BOOST_AUTO_TEST_CASE(the_role_image_enrolls_through_its_boot_node) {
    namespace init = kythira::metal::image_init;
    namespace https = kythira::metal::image_https;
    kythira::metal::testing::swtpm tpm;
    auto t = ht::retrying(tpm.transport());
    auto pcr11 = ht::read_pcr(t, m::image_pcr);
    BOOST_TEST_REQUIRE(pcr11.ok());
    world w(*pcr11);
    auto ek = ht::endorsement_key(t);
    BOOST_TEST_REQUIRE(ek.ok());
    const auto id = w.add_host(*ek);
    const auto file = w.boot_role(id);
    BOOST_TEST_REQUIRE(m::image_init::measure_provisioning(t, file).ok());
    auto p = init::parse_host_provisioning(file);
    BOOST_TEST_REQUIRE(p.ok(), (p.ok() ? "" : p.error()));
    BOOST_TEST(p->host_id == id);

    std::vector<std::string> urls;
    std::vector<std::chrono::seconds> slept;
    auto send = [&](std::string_view url, const https::request& r) -> t2::decoded<https::response> {
        urls.emplace_back(url);
        if (urls.size() == 1) {
            return https::response{503, "uplink down"};
        }
        const auto a = url.ends_with("/v1/enroll/begin")
                           ? m::accept_enroll_begin(w.registry, r.body, "bn-1", ++w.now)
                           : m::accept_enroll_finish(w.registry, w.issuer, r.body, "bn-1", ++w.now);
        return https::response{static_cast<int>(a.status), a.body};
    };
    auto e = init::enroll_host(t, *p, send, [&](std::chrono::seconds s) { slept.push_back(s); });
    BOOST_TEST_REQUIRE(e.ok(), (e.ok() ? "" : e.error()));
    BOOST_TEST(e->attempts == 2);
    BOOST_TEST((slept == std::vector<std::chrono::seconds>{std::chrono::seconds(2)}));
    BOOST_TEST(urls.size() == 3U);
    BOOST_TEST(urls.back() == "https://bn-1.lan:8471/v1/enroll/finish");
    BOOST_TEST(e->certificate_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    BOOST_TEST(e->chain_pem.find("BEGIN CERTIFICATE") != std::string::npos);
    BOOST_TEST(e->ak_unique.size() == 32U);
    BOOST_TEST(e->tls_unique.size() == 32U);
    BOOST_TEST(w.host(id).state == checking);

    // Task 7b-1: the self-checks signed in the TPM by the TLS key, made
    // again from its unique value, verified by the data layer against the
    // certificate just issued; the step is learned from a 409.
    {
        namespace ic = kythira::metal::image_checks;
        const auto ca_file = std::filesystem::temp_directory_path() /
                             ("kythira-attest-ca-" + std::to_string(::getpid()) + ".pem");
        std::ofstream(ca_file) << w.ca.ca_chain_pem();
        const m::checks_verifier verifier(ca_file);
        std::filesystem::remove(ca_file);
        auto keys = ht::load_enrollment_keys(t, e->ak_unique, e->tls_unique);
        BOOST_TEST_REQUIRE(keys.ok(), (keys.ok() ? "" : keys.error()));
        for (int i = 0; i < 50 && w.host(id).step.kind != m::step_kind::checks; ++i) {
            w.now += 1000;
            (void)w.engine->tick(w.now);
        }
        m::self_check_report report{.memory_bytes = std::uint64_t{64} << 30U,
                                    .cpus = 32,
                                    .drives = {{.serial = "D1", .healthy = true}},
                                    .links = {{.name = "eth0", .mbps = 25'000, .storage = true}},
                                    .iommu = true,
                                    .secure_boot = true};
        int posts = 0;
        const auto posted = ic::post_checks(
            id, report, e->certificate_pem, ic::tpm_signer(t, keys->tls.handle), p->boot_url,
            [&](std::string_view, const https::request& r) -> t2::decoded<https::response> {
                ++posts;
                // The certificate is checked at the wall clock's time.
                const auto wall = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::system_clock::now().time_since_epoch())
                                      .count();
                const auto a = m::accept_checks(w.registry, verifier, r.body, "bn-1", wall);
                return https::response{static_cast<int>(a.status), m::encode_checks_answer(a)};
            },
            [](std::chrono::seconds) {});
        ht::unload(t, *keys);
        BOOST_TEST_REQUIRE(posted.accepted, posted.detail);
        BOOST_TEST(posts == 2);
        BOOST_TEST((w.host(id).checks == report));
    }

    // A refusal that retrying cannot change is final at once.
    urls.clear();
    slept.clear();
    auto refused = init::enroll_host(
        t, *p,
        [&](std::string_view url, const https::request&) -> t2::decoded<https::response> {
            urls.emplace_back(url);
            return https::response{403, R"({"error":"not_allowed","message":"no"})"};
        },
        [&](std::chrono::seconds s) { slept.push_back(s); });
    BOOST_TEST_REQUIRE(!refused.ok());
    BOOST_TEST(refused.error().find("refused at begin: HTTP 403") != std::string::npos,
               refused.error());
    BOOST_TEST(urls.size() == 1U);
    BOOST_TEST(slept.empty());
}

// Task 7c-2: an S3 service VM's init enrolls through the host's TPM, as
// hull's proxy gives it: refused while its host has not enrolled, then,
// once the host has with the same TPM, quoted over the host's PCRs and the
// slot's PCR 13 with keys of its own, its certificate naming the service
// only, the host's left as it was.
BOOST_AUTO_TEST_CASE(a_service_vm_enrolls_through_its_hosts_tpm_after_the_host) {
    namespace init = kythira::metal::image_init;
    namespace https = kythira::metal::image_https;
    kythira::metal::testing::swtpm tpm;
    auto t = ht::retrying(tpm.transport());
    BOOST_TEST_REQUIRE(
        ht::extend(t, m::image_pcr, t2::digest(t2::alg::sha256, t2::bytes{'h', 'u', 'l', 'l'}))
            .ok());
    BOOST_TEST_REQUIRE(
        ht::extend(t, m::extra_files_pcr, t2::digest(t2::alg::sha256, t2::bytes{'s', 'v', 'm'}))
            .ok());
    auto pcr11 = ht::read_pcr(t, m::image_pcr);
    auto pcr13 = ht::read_pcr(t, m::extra_files_pcr);
    BOOST_TEST_REQUIRE((pcr11.ok() && pcr13.ok()));
    world w(*pcr11, *pcr13);
    auto ek = ht::endorsement_key(t);
    BOOST_TEST_REQUIRE(ek.ok());
    const auto id = w.add_vm_host(*ek);
    const auto file = w.boot_role(id);
    BOOST_TEST_REQUIRE(init::measure_provisioning(t, file).ok());  // the host's, by hull
    auto p = init::parse_host_provisioning(file);
    BOOST_TEST_REQUIRE(p.ok(), (p.ok() ? "" : p.error()));
    BOOST_TEST_REQUIRE(init::service_vm_line(*p, "s3_storage").ok());

    auto send = [&](std::string_view url, const https::request& r) -> t2::decoded<https::response> {
        const auto a = url.ends_with("/v1/enroll/begin")
                           ? m::accept_enroll_begin(w.registry, r.body, "bn-1", ++w.now)
                           : m::accept_enroll_finish(w.registry, w.issuer, r.body, "bn-1", ++w.now);
        return https::response{static_cast<int>(a.status), a.body};
    };
    const auto no_sleep = [](std::chrono::seconds) {};

    auto early = init::enroll_host(t, *p, send, no_sleep, 1, "s3_storage");
    BOOST_TEST_REQUIRE(!early.ok());
    BOOST_TEST(early.error().find("has not enrolled") != std::string::npos, early.error());

    auto host = init::enroll_host(t, *p, send, no_sleep);
    BOOST_TEST_REQUIRE(host.ok(), (host.ok() ? "" : host.error()));
    const auto host_serial = w.host(id).certificate_serial;
    BOOST_TEST(w.host(id).state == checking);

    auto vm = init::enroll_host(t, *p, send, no_sleep, init::enrollment_attempts, "s3_storage");
    BOOST_TEST_REQUIRE(vm.ok(), (vm.ok() ? "" : vm.error()));
    BOOST_TEST(vm->ak_unique != host->ak_unique);
    BOOST_TEST(vm->tls_unique != host->tls_unique);
    const auto h = w.host(id);
    BOOST_TEST(h.state == checking);
    BOOST_TEST(h.certificate_serial == host_serial);
    const auto& cred = h.service_credentials.at(m::service_kind::s3_storage);
    auto vm_serial = raft::testing::serial_from_certificate_pem(vm->certificate_pem);
    BOOST_TEST_REQUIRE(vm_serial.has_value());
    BOOST_TEST(m::same_serial(cred.certificate_serial, vm_serial->to_hex()));

    // The certificate: the service's common name and its one URI.
    BIO* bio =
        BIO_new_mem_buf(vm->certificate_pem.data(), static_cast<int>(vm->certificate_pem.size()));
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    BOOST_TEST_REQUIRE(cert != nullptr);
    char cn[128] = {};
    X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, cn, sizeof(cn));
    BOOST_TEST(std::string(cn) == m::service_common_name(id, "s3_storage"));
    auto* names =
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    BOOST_TEST_REQUIRE(names != nullptr);
    std::vector<std::string> uris;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
        const auto* n = sk_GENERAL_NAME_value(names, i);
        if (n->type == GEN_URI) {
            const auto* u = n->d.uniformResourceIdentifier;
            uris.emplace_back(reinterpret_cast<const char*>(ASN1_STRING_get0_data(u)),
                              static_cast<std::size_t>(ASN1_STRING_length(u)));
        }
    }
    GENERAL_NAMES_free(names);
    X509_free(cert);
    BOOST_TEST((uris == std::vector<std::string>{m::service_vm_uri(id, "s3_storage")}));
}

BOOST_AUTO_TEST_SUITE_END()
