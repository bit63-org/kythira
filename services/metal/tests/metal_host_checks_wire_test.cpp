// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 9b: a host's self-check report on the wire (.kiro/specs/
// metal-host-lifecycle/ Requirement 7.1, design "Checks before service").
// The report's strict JSON and the signed envelope, through seeded
// mutations; the data layer's verification (the hosts' CA, the host's
// name, the serial on its record, the signature over the exact bytes);
// and the whole path: a host in `checking` posts its signed report to the
// boot surface, beside the data layer and through a boot node apart over
// the uplink, and goes into service, while a boot node relaying another
// boot node's host, a changed report and a report signed with a stale
// certificate are refused and change nothing.

#define BOOST_TEST_MODULE metal_host_checks_wire_test

#include "metal_test_pki.hpp"

#include <boost/test/unit_test.hpp>

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/boot_uplink_wire.hpp>
#include <kythira/metal/host_checks_wire.hpp>
#include <kythira/metal/image_checks.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <openssl/pem.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <ostream>
#include <random>
#include <string>
#include <vector>

namespace m = kythira::metal;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace kythira::metal

namespace {

using enum m::host_state;

auto report() -> m::self_check_report {
    return {.memory_bytes = std::uint64_t{64} << 30U,
            .cpus = 32,
            .drives = {{.serial = "D1", .healthy = true, .iommu_group = 11, .alone = true}},
            .links = {{.name = "eth0", .mbps = 25'000, .storage = true}},
            .iommu = true,
            .secure_boot = true,
            .topology = std::nullopt};
}

auto topology() -> m::host_topology {
    return {.nodes = {{.id = 0, .cpus = "0-15", .memory_mib = 65536},
                      {.id = 1, .cpus = "16-31", .memory_mib = 65536}},
            .cores = {"0,16"},
            .drive_nodes = {{"D1", 0}},
            .iommu_strict = true};
}

auto now_s() -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

auto read_file(const std::string& path) -> std::string {
    std::string out;
    const std::unique_ptr<FILE, decltype(&std::fclose)> f(std::fopen(path.c_str(), "rb"),
                                                          &std::fclose);
    BOOST_TEST_REQUIRE(static_cast<bool>(f));
    char buf[4096];
    for (std::size_t n = 0; (n = std::fread(buf, 1, sizeof(buf), f.get())) > 0;) {
        out.append(buf, n);
    }
    return out;
}

/// A host's certificate and key from `pki`, named as the issuer names it.
struct host_identity {
    std::string cert_pem;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, &EVP_PKEY_free};
    std::string serial_hex;

    host_identity(m::test::test_pki& pki, const std::string& cn) {
        const auto files = pki.issue(cn, "URI:urn:kythira:metal:host:x");
        cert_pem = read_file(files.cert);
        const std::unique_ptr<FILE, decltype(&std::fclose)> f(std::fopen(files.key.c_str(), "rb"),
                                                              &std::fclose);
        key.reset(PEM_read_PrivateKey(f.get(), nullptr, nullptr, nullptr));
        BOOST_TEST_REQUIRE(static_cast<bool>(key));
        auto serial = raft::testing::serial_from_certificate_pem(cert_pem);
        BOOST_TEST_REQUIRE(serial.has_value());
        serial_hex = serial->to_hex();
    }

    [[nodiscard]] auto sign(const m::checks_submission& s) const -> std::string {
        return m::encode_signed_checks(
            m::sign_checks(m::encode_checks_json(s), cert_pem, key.get()));
    }
};

}  // namespace

// The report's JSON: a round trip with and without a topology, and the
// strict decoder's refusals.
BOOST_AUTO_TEST_CASE(the_report_json_round_trips_and_is_strict) {
    m::checks_submission s{.host_id = 7, .seq = 12, .report = report()};
    auto d = m::decode_checks_json(m::encode_checks_json(s));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((d.value() == s));
    s.report.topology = topology();
    d = m::decode_checks_json(m::encode_checks_json(s));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((d.value() == s));

    auto refused = [](const std::string& body, const std::string& why) {
        const auto r = m::decode_checks_json(body);
        BOOST_TEST(!r.ok(), body);
        if (!r.ok()) {
            BOOST_TEST(r.error().find(why) != std::string::npos, r.error());
        }
    };
    const std::string base =
        R"({"HostId":7,"Seq":1,"MemoryBytes":1,"Cpus":1,"Iommu":true,"SecureBoot":true,)";
    refused(base + R"("Drives":[],"Links":[]})" + "x", "not JSON");
    refused(base + R"("Drives":[],"Links":[],"Extra":1})", "unknown field \"Extra\"");
    refused(base + R"("Drives":[]})", "Links is missing");
    refused(base + R"("Drives":[{"Serial":"a","Healthy":true,"IommuGroup":1}],"Links":[]})",
            "Alone is missing");
    refused(base + R"("Drives":[],"Links":[{"Name":"a","Mbps":4294967296,"Storage":true}]})",
            "past 2^32");
    refused(base + R"("Drives":[],"Links":[{"Name":"a","Mbps":"fast","Storage":true}]})",
            "not a non-negative integer");
    refused(base + R"("Drives":[1],"Links":[]})", "not an object");
    refused(base + R"("Drives":[{"Serial":"a","Healthy":true,"IommuGroup":1,"Alone":true},)"
                   R"({"Serial":"a","Healthy":true,"IommuGroup":2,"Alone":true}],"Links":[]})",
            "reported twice");
    refused(base + R"("Drives":[],"Links":[],"Topology":{"IommuStrict":true,"Nodes":[],)"
                   R"("Cores":[],"DriveNodes":{"a":-1}}})",
            "DriveNodes");
    refused(R"({"HostId":0,"Seq":1,"MemoryBytes":1,"Cpus":1,"Iommu":true,"SecureBoot":true,)"
            R"("Drives":[],"Links":[]})",
            "HostId is 0");
    refused(std::string(m::max_checks_body + 1, ' '), "512 KiB");
}

// Seeded mutations of a report and of the envelope decode or are refused;
// nothing throws.
BOOST_AUTO_TEST_CASE(mutated_bodies_decode_or_are_refused) {
    m::checks_submission s{.host_id = 7, .seq = 12, .report = report()};
    s.report.topology = topology();
    const auto json = m::encode_checks_json(s);
    const auto envelope = m::encode_signed_checks(
        {.report = json, .certificate_pem = "-----BEGIN CERTIFICATE-----", .signature = {1, 2}});
    BOOST_TEST(m::decode_signed_checks(envelope).ok());
    std::mt19937_64 rng(97);
    for (const auto& body : {json, envelope}) {
        for (int i = 0; i < 3000; ++i) {
            auto b = body;
            const auto edits = 1 + rng() % 4;
            for (std::uint64_t k = 0; k < edits; ++k) {
                b[rng() % b.size()] = static_cast<char>(rng());
            }
            if (rng() % 8 == 0) {
                b.resize(rng() % b.size());
            }
            BOOST_CHECK_NO_THROW((void)m::decode_checks_json(b));
            BOOST_CHECK_NO_THROW((void)m::decode_signed_checks(b));
        }
    }
}

// The data layer takes a report only from the host it names, signed with
// the certificate on the host's record, issued by the hosts' CA, over the
// exact bytes it arrived as.
BOOST_AUTO_TEST_CASE(only_the_hosts_own_signature_verifies) {
    m::test::test_pki pki;
    m::test::test_pki other_ca;
    const host_identity host(pki, m::host_common_name(7));
    const m::checks_verifier v(pki.ca_path());
    const m::checks_submission s{.host_id = 7, .seq = 3, .report = report()};

    auto signed_ = m::sign_checks(m::encode_checks_json(s), host.cert_pem, host.key.get());
    auto ok = v.verify(signed_, 7, host.serial_hex, now_s());
    BOOST_TEST_REQUIRE(ok.ok(), ok.error());
    BOOST_TEST((ok.value() == s));

    auto refused = [&](const m::signed_checks& x, std::uint64_t id, const std::string& serial,
                       std::int64_t at, const std::string& why) {
        const auto r = v.verify(x, id, serial, at);
        BOOST_TEST(!r.ok());
        if (!r.ok()) {
            BOOST_TEST(r.error().find(why) != std::string::npos, r.error());
        }
    };
    // Another host's record, or a renewed certificate on this one's.
    refused(signed_, 8, host.serial_hex, now_s(), "not host 8's");
    refused(signed_, 7, "7f", now_s(), "not the one on the host's record");
    refused(signed_, 7, "", now_s(), "no certificate on its record");
    // Expired.
    refused(signed_, 7, host.serial_hex, now_s() + 7200, "does not chain");
    // A changed report: one byte of the signed bytes.
    auto changed = signed_;
    changed.report[changed.report.find("25000")] = '1';
    refused(changed, 7, host.serial_hex, now_s(), "signature does not verify");
    // Signed with a key that is not the certificate's.
    const host_identity impostor(pki, m::host_common_name(7));
    auto wrong_key = m::sign_checks(m::encode_checks_json(s), host.cert_pem, impostor.key.get());
    refused(wrong_key, 7, host.serial_hex, now_s(), "signature does not verify");
    // A certificate from another CA, even with the right name.
    const host_identity foreign(other_ca, m::host_common_name(7));
    refused(m::sign_checks(m::encode_checks_json(s), foreign.cert_pem, foreign.key.get()), 7,
            foreign.serial_hex, now_s(), "does not chain");
    // A report that names another host than its certificate.
    const m::checks_submission elsewhere{.host_id = 8, .seq = 3, .report = report()};
    refused(m::sign_checks(m::encode_checks_json(elsewhere), host.cert_pem, host.key.get()), 7,
            host.serial_hex, now_s(), "names another host");
    // Garbage where the certificate goes.
    auto no_cert = signed_;
    no_cert.certificate_pem = "not a certificate";
    refused(no_cert, 7, host.serial_hex, now_s(), "not a PEM certificate");
}

namespace {

/// A registry with two boot nodes, simulated hosts whose checks reports
/// the test sends itself, and the leader's passes.
struct world {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::workflow_config cfg;
    std::unique_ptr<m::workflow_engine> engine =
        std::make_unique<m::workflow_engine>(registry, cfg);
    m::boot_agent boot{"bn-1", registry, drivers.lookup()};
    m::boot_agent boot2{"bn-2", registry, drivers.lookup()};
    m::simulated_environment env{fleet, registry};
    std::int64_t now = 1'000'000;

    world() {
        env.play_checks = false;
        put(m::put_boot_node_command{.id = "bn-1", .certificate_fingerprint = m::bytes(32, 1)});
        put(m::put_boot_node_command{.id = "bn-2", .certificate_fingerprint = m::bytes(32, 2)});
    }

    auto put(m::registry_operation op) -> m::registry_result {
        const auto r =
            registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        return *r;
    }

    auto add_host(std::uint64_t machine, const std::string& boot_node) -> std::uint64_t {
        m::register_host_command c;
        c.role = m::host_role::khold;
        char mac[18];
        std::snprintf(mac, sizeof(mac), "02:00:00:00:0b:%02x", static_cast<unsigned>(machine));
        c.identity = {.ek_hash = m::bytes(32, static_cast<std::uint8_t>(machine)),
                      .macs = {mac},
                      .serial = "SN-" + std::to_string(machine)};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = boot_node;
        const auto r = put(c);
        BOOST_TEST_REQUIRE(r.ok(), r.detail);
        return r.id;
    }

    auto pass() -> void {
        now += 1000;
        (void)engine->tick(now);
        (void)boot.tick(now);
        (void)boot2.tick(now);
        (void)env.tick(now);
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    template<typename Pred> auto until(Pred p, int passes = 300) -> bool {
        for (int i = 0; i < passes; ++i) {
            if (p()) {
                return true;
            }
            pass();
        }
        return p();
    }

    /// Drives `id` to its checks step, enrolled with the certificate of
    /// serial `serial_hex`.
    auto to_checks(std::uint64_t id, const std::string& serial_hex) -> std::uint64_t {
        BOOST_TEST_REQUIRE(
            put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service}).ok());
        BOOST_TEST_REQUIRE(until([&] {
            const auto h = host(id);
            return h.state == checking && h.step.kind == m::step_kind::checks;
        }));
        BOOST_TEST_REQUIRE(
            put(m::set_certificate_command{.host_id = id, .certificate_serial = serial_hex}).ok());
        return host(id).step.seq;
    }
};

/// The data layer's answer.
auto outcome(const std::string& body) -> std::string {
    return std::string(boost::json::parse(body).as_object().at("Outcome").as_string());
}

}  // namespace

// Beside the data layer: the boot surface hands the report to the
// registry. Reports are refused until a CA is configured, and once one is
// a report that verifies finishes the step.
BOOST_AUTO_TEST_CASE(a_signed_report_through_the_boot_surface_finishes_checks) {
    m::test::test_pki pki;
    world w;
    const auto id = w.add_host(1, "bn-1");
    const host_identity host(pki, m::host_common_name(id));
    const auto seq = w.to_checks(id, host.serial_hex);

    m::local_uplink local(w.registry, "bn-1", [&] { return now_s() * 1000; });
    m::directory_image_store images(pki.dir());
    m::boot_server server({}, local, images);
    auto post = [&](const std::string& body) {
        return server.handle({.method = "POST", .target = "/v1/checks", .body = body});
    };
    const auto body = host.sign({.host_id = id, .seq = seq, .report = report()});
    BOOST_TEST(post(body).status == 501U);  // no CA yet
    BOOST_TEST(server.handle({.method = "GET", .target = "/v1/checks"}).status == 405U);

    const m::checks_verifier v(pki.ca_path());
    local.take_checks(&v);
    BOOST_TEST(post("{}").status == 400U);
    // Signed for a step the host is not on.
    auto r = post(host.sign({.host_id = id, .seq = seq + 1, .report = report()}));
    BOOST_TEST(r.status == 409U, r.body);
    // The host, whose signature verified, learns the step it is on.
    BOOST_TEST(m::image_checks::current_seq(r.body).value_or(0) == seq);
    r = post(body);
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    BOOST_TEST(outcome(r.body) == "done");
    BOOST_TEST(r.content_type == "application/json");
    BOOST_TEST((w.host(id).checks == report()));
    BOOST_TEST(w.host(id).events.back().actor ==
               "host/" + std::to_string(id) + " via boot-node/bn-1");
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == in_service; }));

    // A report below the host's minimums is taken, and fails the step.
    const auto id2 = w.add_host(2, "bn-1");
    const host_identity host2(pki, m::host_common_name(id2));
    const auto seq2 = w.to_checks(id2, host2.serial_hex);
    auto slow = report();
    slow.links[0].mbps = 10'000;
    r = post(host2.sign({.host_id = id2, .seq = seq2, .report = slow}));
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    BOOST_TEST(outcome(r.body) == "failed");
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id2).state == failed; }));
    BOOST_TEST(w.host(id2).failure_reason == "checks failed: no storage link at 25 Gb/s");
}

// A boot node apart: the report goes over the uplink unchanged, and the
// data layer takes it only for the caller's own hosts, from the host
// itself. The data layer down is a 503 the host retries.
BOOST_AUTO_TEST_CASE(a_boot_node_apart_relays_but_cannot_forge) {
    m::test::test_pki pki;
    world w;
    const m::checks_verifier v(pki.ca_path());
    const auto id = w.add_host(3, "bn-1");
    const host_identity host(pki, m::host_common_name(id));
    const auto seq = w.to_checks(id, host.serial_hex);

    bool up = true;
    auto uplink_for = [&](std::uint8_t fingerprint) {
        return m::remote_uplink(
            [&, fingerprint](std::string_view method, std::string_view path,
                             std::string body) -> std::optional<std::pair<unsigned, std::string>> {
                if (!up) {
                    return std::nullopt;
                }
                const auto r = m::serve_boot_uplink(w.registry, method, path, body,
                                                    m::bytes(32, fingerprint), now_s() * 1000, &v);
                return std::pair{r.status, r.body};
            });
    };
    auto bn1 = uplink_for(1);
    auto bn2 = uplink_for(2);
    const auto body = host.sign({.host_id = id, .seq = seq, .report = report()});

    // bn-2 relaying bn-1's host is refused.
    auto r = bn2.checks(body);
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->first == 403U);
    // bn-1 cannot pass off a report of its own making as the host's.
    auto forged = m::decode_signed_checks(body).value();
    forged.report = m::encode_checks_json({.host_id = id, .seq = seq, .report = [] {
                                               auto x = report();
                                               x.secure_boot = false;
                                               return x;
                                           }()});
    r = bn1.checks(m::encode_signed_checks(forged));
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->first == 403U, r->second);
    BOOST_TEST(!w.host(id).checks.has_value());

    // The data layer unreachable: nothing, so the boot surface says 503.
    up = false;
    BOOST_TEST(!bn1.checks(body).has_value());
    m::directory_image_store images(pki.dir());
    m::boot_server server({}, bn1, images);
    BOOST_TEST(server.handle({.method = "POST", .target = "/v1/checks", .body = body}).status ==
               503U);
    up = true;
    const auto ok = server.handle({.method = "POST", .target = "/v1/checks", .body = body});
    BOOST_TEST_REQUIRE(ok.status == 200U, ok.body);
    BOOST_TEST(outcome(ok.body) == "done");
    // The same report again is the same answer.
    const auto again = server.handle({.method = "POST", .target = "/v1/checks", .body = body});
    BOOST_TEST(again.status == 200U, again.body);
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == in_service; }));

    // Without a CA the uplink refuses reports.
    const auto none = m::serve_boot_uplink(w.registry, "POST", m::boot_checks_path, body,
                                           m::bytes(32, 1), now_s() * 1000);
    BOOST_TEST(none.status == 501U);
}

// Task 7b-1: the role image's own poster against the boot surface. It
// knows no step, so it signs for step 0, learns the current one from the
// 409 and signs again; before the step begins it waits.
BOOST_AUTO_TEST_CASE(the_role_image_learns_its_step_and_finishes_checks) {
    m::test::test_pki pki;
    world w;
    const auto id = w.add_host(3, "bn-1");
    const host_identity host(pki, m::host_common_name(id));
    m::local_uplink local(w.registry, "bn-1", [&] { return now_s() * 1000; });
    m::directory_image_store images(pki.dir());
    m::boot_server server({}, local, images);
    const m::checks_verifier v(pki.ca_path());
    local.take_checks(&v);

    // ECDSA over the digest, as TPM2_Sign does it.
    const m::image_checks::report_signer sign =
        [&](m::tpm2::byte_view digest) -> m::tpm2::decoded<m::bytes> {
        const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new(host.key.get(), nullptr), &EVP_PKEY_CTX_free);
        std::size_t n = 0;
        if (!ctx || EVP_PKEY_sign_init(ctx.get()) != 1 ||
            EVP_PKEY_sign(ctx.get(), nullptr, &n, digest.data(), digest.size()) != 1) {
            return m::tpm2::failed("cannot sign");
        }
        m::bytes sig(n);
        if (EVP_PKEY_sign(ctx.get(), sig.data(), &n, digest.data(), digest.size()) != 1) {
            return m::tpm2::failed("cannot sign");
        }
        sig.resize(n);
        return sig;
    };
    std::vector<std::uint64_t> seqs;
    bool begun = false;
    std::uint64_t seq = 0;
    const m::image_init::sender send =
        [&](std::string_view url,
            const m::image_https::request& req) -> m::tpm2::decoded<m::image_https::response> {
        BOOST_TEST(url == "https://bn/v1/checks");
        const auto sent = m::decode_signed_checks(req.body);
        BOOST_TEST_REQUIRE(sent.ok());
        seqs.push_back(m::decode_checks_json(sent->report)->seq);
        if (!begun) {
            begun = true;
            seq = w.to_checks(id, host.serial_hex);
            return m::image_https::response{409, R"({"message":"the host has not enrolled"})"};
        }
        const auto r = server.handle({.method = "POST", .target = "/v1/checks", .body = req.body});
        return m::image_https::response{static_cast<int>(r.status), r.body};
    };
    int slept = 0;
    const auto posted =
        m::image_checks::post_checks(id, report(), host.cert_pem, sign, "https://bn", send,
                                     [&](std::chrono::seconds) { ++slept; });
    BOOST_TEST_REQUIRE(posted.accepted, posted.detail);
    BOOST_TEST((seqs == std::vector<std::uint64_t>{0, 0, seq}));
    BOOST_TEST(slept == 1);
    BOOST_TEST((w.host(id).checks == report()));

    // A refusal that is not about the step is final.
    const auto refused = m::image_checks::post_checks(
        id + 100, report(), host.cert_pem, sign, "https://bn",
        [&](std::string_view,
            const m::image_https::request& req) -> m::tpm2::decoded<m::image_https::response> {
            const auto r =
                server.handle({.method = "POST", .target = "/v1/checks", .body = req.body});
            return m::image_https::response{static_cast<int>(r.status), r.body};
        },
        [&](std::chrono::seconds) { ++slept; });
    BOOST_TEST(!refused.accepted);
    BOOST_TEST(refused.status == 404);
    BOOST_TEST(refused.attempts == 1);
}
