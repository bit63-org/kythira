// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The data layer serving enrollment and renewal (metal-host-lifecycle
// task 8b, Requirements 6.1, 6.4, 6.6 and 9.2): a simulated TPM enrolls a
// host the workflow booted, through the registry, the CA and the
// committed session, then renews over its certificate; a quote of an
// unexpected boot fails the host at enrollment and cordons it at renewal.

#define BOOST_TEST_MODULE metal_enrollment_service_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/boot_uplink_wire.hpp>
#include <kythira/metal/enrollment_service.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/simulated_tpm.hpp>
#include <kythira/metal/workflow.hpp>

#include <raft/certificate_authority.hpp>
#include <raft/certificate_serial_x509.hpp>

#include <boost/json.hpp>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace m = kythira::metal;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace kythira::metal

namespace {

using enum m::host_state;

auto bytes_of(std::string_view s) -> m::bytes {
    return {s.begin(), s.end()};
}

/// A registry with one boot node and an image, the leader's passes, and a
/// simulated TPM whose PCRs hold what the image, firmware and provisioning
/// file measure.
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
    m::simulated_tpm tpm;
    std::int64_t now = 1'000'000;
    std::uint64_t image = 0;

    world() {
        env.play_enrollment = false;
        put(m::put_boot_node_command{
            .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "bn-1.lan:8471"});
        for (const unsigned pcr : {0U, 2U, 7U}) {
            tpm.extend(pcr, bytes_of("firmware"));
        }
        tpm.extend(m::image_pcr, bytes_of("role image"));
        image = put(m::put_image_command{.name = "khold-1",
                                         .role = m::host_role::khold,
                                         .s3_bucket = "images",
                                         .s3_key = "khold-1.efi",
                                         .digest = m::bytes(32, 9),
                                         .pcr11 = tpm.pcr(m::image_pcr)})
                    .id;
    }

    auto put(m::registry_operation op) -> m::registry_result {
        const auto r =
            registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        return *r;
    }

    auto add_host() -> std::uint64_t {
        m::register_host_command c;
        c.role = m::host_role::khold;
        c.identity = {.ek_hash = m::ek_hash(tpm.ek_public()),
                      .macs = {"02:00:00:00:0c:01"},
                      .serial = "SN-1"};
        c.power.driver = m::power_driver::simulated;
        c.image_id = image;
        c.boot_node = "bn-1";
        return put(c).id;
    }

    auto pass() -> void {
        now += 1000;
        (void)engine->tick(now);
        (void)boot.tick(now);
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

    /// Boots `id` into its role image, which measures the provisioning file
    /// its boot node served into PCR 15 (and `pcr11_extra` into PCR 11, for
    /// an image other than the one the registry expects).
    auto boot_role_image(std::uint64_t id, std::string_view pcr11_extra = {}) -> void {
        BOOST_TEST_REQUIRE(
            put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service}).ok());
        BOOST_TEST_REQUIRE(until([&] { return host(id).state == booting; }));
        std::string file;
        BOOST_TEST_REQUIRE(registry.read([&](const m::registry_state_machine<>& sm) {
            const auto* h = sm.host(id);
            file = m::provisioning_file(*h, *sm.boot_node(h->boot_node));
        }));
        tpm.extend(m::provisioning_pcr, bytes_of(file));
        if (!pcr11_extra.empty()) {
            tpm.extend(m::image_pcr, bytes_of(pcr11_extra));
        }
    }

    auto begin(std::uint64_t id, const std::optional<std::string>& via = "bn-1")
        -> m::enrollment_answer {
        return m::accept_enroll_begin(
            registry,
            m::encode_begin_request({.host_id = id,
                                     .ek_public = m::tpm2b_public(tpm.ek_public()),
                                     .ak_public = m::tpm2b_public(tpm.ak_public()),
                                     .service = {}}),
            via, ++now);
    }

    auto finish_body(std::uint64_t id, const m::enrollment_answer& challenge) -> std::string {
        BOOST_TEST_REQUIRE(challenge.status == 200U, challenge.body);
        auto c = m::decode_challenge(challenge.body);
        BOOST_TEST_REQUIRE(c.ok(), c.error());
        return m::encode_finish_request(id, tpm.evidence(c.value(), id));
    }

    /// Enrolls `id`, which `boot_role_image` booted; returns the
    /// certificate's serial.
    auto enroll(std::uint64_t id) -> std::string {
        const auto a =
            m::accept_enroll_finish(registry, issuer, finish_body(id, begin(id)), "bn-1", ++now);
        BOOST_TEST_REQUIRE(a.status == 200U, a.body);
        return serial_in(a.body);
    }

    static auto serial_in(const std::string& reply) -> std::string {
        const auto pem =
            std::string(boost::json::parse(reply).as_object().at("certificate").as_string());
        auto serial = raft::testing::serial_from_certificate_pem(pem);
        BOOST_TEST_REQUIRE(serial.has_value());
        return serial->to_hex();
    }
};

auto error_of(const m::enrollment_answer& a) -> std::string {
    const auto o = boost::json::parse(a.body).as_object();
    return std::string(o.at("error").as_string()) + ": " + std::string(o.at("message").as_string());
}

auto has(const std::string& text, std::string_view part) -> bool {
    return text.find(part) != std::string::npos;
}

}  // namespace

// The whole exchange: begin moves the booted host to enrolling and commits
// the session; finish issues a certificate and moves it to checking with
// that serial, its firmware pinned and its attestation key recorded; then
// a renewal under that certificate replaces the serial.
BOOST_AUTO_TEST_CASE(a_host_enrolls_through_the_data_layer_and_renews) {
    world w;
    w.env.play_checks = false;
    const auto id = w.add_host();
    w.boot_role_image(id);

    // Only its own boot node relays for it.
    auto a = w.begin(id, "bn-2");
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(w.host(id).state == booting);

    const auto challenge = w.begin(id);
    BOOST_TEST_REQUIRE(challenge.status == 200U, challenge.body);
    auto h = w.host(id);
    BOOST_TEST(h.state == enrolling);
    BOOST_TEST_REQUIRE(h.enrollment.has_value());
    BOOST_TEST(!h.enrollment->renewal);
    BOOST_TEST(h.enrollment->credential_digest.size() == 32U);
    BOOST_TEST((h.enrollment->pcrs == std::vector<std::uint32_t>{0, 2, 7, 11, 15}));

    // The session survives a snapshot, as a follower that becomes leader
    // between begin and finish restores it.
    BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
        m::registry_state_machine<> copy;
        copy.restore_from_snapshot(sm.get_state(), 1);
        BOOST_TEST((copy.host(id)->enrollment == h.enrollment));
    }));

    const auto body = w.finish_body(id, challenge);
    a = m::accept_enroll_finish(w.registry, w.issuer, body, "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto serial = world::serial_in(a.body);
    h = w.host(id);
    BOOST_TEST(h.state == checking);
    BOOST_TEST(h.certificate_serial == serial);
    BOOST_TEST(h.pinned_pcrs.size() == 3U);
    BOOST_TEST((h.pinned_pcrs.at(0) == w.tpm.pcr(0)));
    BOOST_TEST((h.ak_public == m::tpm2b_public(w.tpm.ak_public())));
    BOOST_TEST(!h.enrollment.has_value());
    // The issuer recorded is the CA's own key (task 14a-2).
    const auto ca_key = m::detail::key_sha256_of(w.ca.root_certificate_pem());
    BOOST_TEST_REQUIRE(ca_key.has_value());
    BOOST_TEST((h.certificate_issuer == *ca_key));
    const auto o = boost::json::parse(a.body).as_object();
    BOOST_TEST(has(std::string(o.at("chain").as_string()), "BEGIN CERTIFICATE"));
    BOOST_TEST(std::string(o.at("not_after").as_string()).size() == 20U);

    // The same finish again finds no session.
    a = m::accept_enroll_finish(w.registry, w.issuer, body, "bn-1", ++w.now);
    BOOST_TEST(a.status == 409U, a.body);

    // Renewal: only under the current certificate, and only its own.
    const std::string renew_begin = R"({"host_id":)" + std::to_string(id) + "}";
    a = m::accept_renew_begin(w.registry, renew_begin, {.host_id = id, .serial_hex = "0abc"},
                              ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    a = m::accept_renew_begin(w.registry, renew_begin, {.host_id = id + 1, .serial_hex = serial},
                              ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    const m::renewal_caller caller{.host_id = id, .serial_hex = serial};
    const auto renewal = m::accept_renew_begin(w.registry, renew_begin, caller, ++w.now);
    BOOST_TEST_REQUIRE(renewal.status == 200U, renewal.body);
    BOOST_TEST(!has(renewal.body, "id_object"));
    BOOST_TEST_REQUIRE(w.host(id).enrollment.has_value());
    BOOST_TEST(w.host(id).enrollment->renewal);

    a = m::accept_renew_finish(w.registry, w.issuer, w.finish_body(id, renewal), caller, ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto renewed = world::serial_in(a.body);
    BOOST_TEST(renewed != serial);
    h = w.host(id);
    BOOST_TEST(h.certificate_serial == renewed);
    BOOST_TEST((h.certificate_issuer == *ca_key));
    BOOST_TEST(h.state == checking);
    BOOST_TEST(!h.enrollment.has_value());

    // The old certificate renews no more.
    a = m::accept_renew_begin(w.registry, renew_begin, caller, ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
}

// A genuine quote of a boot the registry does not expect: at enrollment
// the host fails with the mismatched PCR named; at renewal, after its
// firmware changed in service, it is cordoned and gets no certificate.
BOOST_AUTO_TEST_CASE(a_quote_of_an_unexpected_boot_fails_enrollment_and_cordons_at_renewal) {
    {
        world w;
        const auto id = w.add_host();
        w.boot_role_image(id, "an image nobody published");
        const auto a = m::accept_enroll_finish(w.registry, w.issuer, w.finish_body(id, w.begin(id)),
                                               "bn-1", ++w.now);
        BOOST_TEST(a.status == 403U, a.body);
        BOOST_TEST(has(error_of(a), "attestation_failed: attestation at enrollment: PCR 11 is"),
                   error_of(a));
        const auto h = w.host(id);
        BOOST_TEST(h.state == failed);
        BOOST_TEST(h.failed_from == enrolling);
        BOOST_TEST(has(h.failure_reason, "PCR 11 is"), h.failure_reason);
        BOOST_TEST(h.certificate_serial.empty());
    }

    world w;
    const auto id = w.add_host();
    w.boot_role_image(id);
    const auto serial = w.enroll(id);
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == in_service; }));

    w.tpm.extend(0, bytes_of("firmware the registry never saw"));
    const m::renewal_caller caller{.host_id = id, .serial_hex = serial};
    const auto renewal = m::accept_renew_begin(
        w.registry, R"({"host_id":)" + std::to_string(id) + "}", caller, ++w.now);
    const auto a =
        m::accept_renew_finish(w.registry, w.issuer, w.finish_body(id, renewal), caller, ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "attestation at renewal: PCR 0 is"), error_of(a));
    const auto h = w.host(id);
    BOOST_TEST(h.state == cordoned);
    BOOST_TEST(h.certificate_serial == serial);
    BOOST_TEST(!h.enrollment.has_value());
}

// What refuses without moving the host: another TPM's endorsement key, a
// finish past the session's ten minutes or answering an older session, a
// service VM (until the catalog records PCR 13), and bad bodies.
BOOST_AUTO_TEST_CASE(refusals_move_nothing_and_the_host_may_begin_again) {
    world w;
    w.env.play_checks = false;
    const auto id = w.add_host();
    w.boot_role_image(id);

    m::simulated_tpm other;
    auto a = m::accept_enroll_begin(
        w.registry,
        m::encode_begin_request({.host_id = id,
                                 .ek_public = m::tpm2b_public(other.ek_public()),
                                 .ak_public = m::tpm2b_public(other.ak_public()),
                                 .service = {}}),
        "bn-1", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "not the one registered"), error_of(a));
    BOOST_TEST(w.host(id).state == enrolling);  // begun, with no session
    BOOST_TEST(!w.host(id).enrollment.has_value());

    // Expired: ten minutes after begin, nothing is issued and nothing moves.
    const auto first = w.begin(id);
    const auto stale = w.finish_body(id, first);
    a = m::accept_enroll_finish(w.registry, w.issuer, stale, "bn-1", w.now + 600'000);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "expired"), error_of(a));
    BOOST_TEST(w.host(id).state == enrolling);

    // A new begin replaces the session: the old evidence quotes its nonce.
    const auto second = w.begin(id);
    a = m::accept_enroll_finish(w.registry, w.issuer, stale, "bn-1", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(w.host(id).state == enrolling);
    a = m::accept_enroll_finish(w.registry, w.issuer, w.finish_body(id, second), "bn-1", ++w.now);
    BOOST_TEST(a.status == 200U, a.body);
    BOOST_TEST(w.host(id).state == checking);

    // A service VM, a host nobody registered, and bodies that are not the
    // messages.
    a = m::accept_enroll_begin(
        w.registry,
        m::encode_begin_request({.host_id = id,
                                 .ek_public = m::tpm2b_public(w.tpm.ek_public()),
                                 .ak_public = m::tpm2b_public(w.tpm.ak_public()),
                                 .service = "s3_storage"}),
        "bn-1", ++w.now);
    BOOST_TEST(a.status == 501U, a.body);
    a = m::accept_enroll_begin(
        w.registry,
        m::encode_begin_request({.host_id = 99,
                                 .ek_public = m::tpm2b_public(w.tpm.ek_public()),
                                 .ak_public = m::tpm2b_public(w.tpm.ak_public()),
                                 .service = {}}),
        std::nullopt, ++w.now);
    BOOST_TEST(a.status == 404U, a.body);
    for (const std::string body : {"", "{}", R"({"host_id":1,"extra":2})", "[1]"}) {
        BOOST_TEST(m::accept_enroll_begin(w.registry, body, std::nullopt, ++w.now).status == 400U);
        BOOST_TEST(
            m::accept_enroll_finish(w.registry, w.issuer, body, std::nullopt, ++w.now).status ==
            400U);
        BOOST_TEST(m::accept_renew_begin(w.registry, body, {.host_id = id}, ++w.now).status ==
                   400U);
    }

    // The registry itself refuses a session it cannot use.
    const auto r = w.registry.propose(
        {.now_ms = ++w.now,
         .actor = "x",
         .op = m::begin_enrollment_command{.host_id = id,
                                           .session = {.ak_public = m::bytes(8, 1),
                                                       .nonce = m::bytes(32, 2),
                                                       .pcrs = {0},
                                                       .expires_ms = w.now + 1000,
                                                       .renewal = true}}});
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(!r->ok());  // not the attestation key recorded at enrollment
    BOOST_TEST(has(r->detail, "recorded at enrollment"), r->detail);
}

// On the wire: the boot surface beside the data layer hands the steps to
// the enrollment handler, and a boot node apart relays them over the
// uplink unchanged, for its own hosts only. Without a CA both refuse with
// 501; the data layer unreachable is a 503 the host retries.
BOOST_AUTO_TEST_CASE(enrollment_goes_through_the_boot_surface_and_the_uplink) {
    world w;
    w.env.play_checks = false;
    const auto handler = m::make_enrollment_handler(w.registry, w.issuer);
    m::directory_image_store images(std::filesystem::temp_directory_path());

    // Beside the data layer.
    const auto id = w.add_host();
    w.boot_role_image(id);
    m::local_uplink local(w.registry, "bn-1", [&] { return ++w.now; });
    m::boot_server beside({}, local, images);
    auto post = [](m::boot_server& server, std::string_view step, const std::string& body) {
        return server.handle(
            {.method = "POST", .target = "/v1/enroll/" + std::string(step), .body = body});
    };
    const auto begin_body =
        m::encode_begin_request({.host_id = id,
                                 .ek_public = m::tpm2b_public(w.tpm.ek_public()),
                                 .ak_public = m::tpm2b_public(w.tpm.ak_public()),
                                 .service = {}});
    BOOST_TEST(post(beside, "begin", begin_body).status == 501U);  // no CA yet
    BOOST_TEST(w.host(id).state == booting);
    local.take_enrollment(handler);
    BOOST_TEST(beside.handle({.method = "GET", .target = "/v1/enroll/begin"}).status == 405U);
    BOOST_TEST(post(beside, "begin", std::string(70 * 1024, ' ')).status == 413U);
    auto r = post(beside, "begin", begin_body);
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    BOOST_TEST(r.content_type == "application/json");
    r = post(beside, "finish", w.finish_body(id, {.status = r.status, .body = r.body}));
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    BOOST_TEST(w.host(id).state == checking);
    BOOST_TEST(w.host(id).events.back().actor ==
               "host/" + std::to_string(id) + " via boot-node/bn-1");

    // A boot node apart, for a second host with its own TPM.
    world w2;
    w2.env.play_checks = false;
    w2.put(m::put_boot_node_command{
        .id = "bn-2", .certificate_fingerprint = m::bytes(32, 2), .address = "bn-2.lan:8471"});
    const auto handler2 = m::make_enrollment_handler(w2.registry, w2.issuer);
    const auto id2 = w2.add_host();
    w2.boot_role_image(id2);
    bool up = true;
    const m::enrollment_handler* served = &handler2;
    auto uplink_for = [&](std::uint8_t fingerprint) {
        return m::remote_uplink(
            [&, fingerprint](std::string_view method, std::string_view path,
                             std::string body) -> std::optional<std::pair<unsigned, std::string>> {
                if (!up) {
                    return std::nullopt;
                }
                const auto out =
                    m::serve_boot_uplink(w2.registry, method, path, body, m::bytes(32, fingerprint),
                                         ++w2.now, nullptr, served);
                return std::pair{out.status, out.body};
            });
    };
    auto bn1 = uplink_for(1);
    auto bn2 = uplink_for(2);
    const auto begin2 = m::encode_begin_request({.host_id = id2,
                                                 .ek_public = m::tpm2b_public(w2.tpm.ek_public()),
                                                 .ak_public = m::tpm2b_public(w2.tpm.ak_public()),
                                                 .service = {}});
    auto a = bn2.enroll("begin", begin2);  // not bn-2's host
    BOOST_TEST_REQUIRE(a.has_value());
    BOOST_TEST(a->first == 403U, a->second);
    served = nullptr;
    a = bn1.enroll("begin", begin2);
    BOOST_TEST_REQUIRE(a.has_value());
    BOOST_TEST(a->first == 501U, a->second);
    served = &handler2;

    m::boot_server apart({}, bn1, images);
    up = false;
    BOOST_TEST(post(apart, "begin", begin2).status == 503U);
    BOOST_TEST(w2.host(id2).state == booting);
    up = true;
    r = post(apart, "begin", begin2);
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    r = post(apart, "finish", w2.finish_body(id2, {.status = r.status, .body = r.body}));
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    const auto h = w2.host(id2);
    BOOST_TEST(h.state == checking);
    BOOST_TEST(h.certificate_serial == world::serial_in(r.body));
}

// Renewal on the uplink listener (task 8b-3): the caller is the one host
// its verified certificate names, under the serial on the record however
// the listener prints it; a service VM's or a boot node's certificate
// renews nothing.
BOOST_AUTO_TEST_CASE(a_host_renews_on_the_uplink_under_its_own_certificate) {
    using names = std::vector<std::string>;
    BOOST_TEST(m::same_serial("00ab", "ab"));
    BOOST_TEST(m::same_serial("0AB", "00ab"));
    BOOST_TEST(!m::same_serial("ab", "abc"));
    BOOST_TEST(!m::same_serial("", ""));
    auto c = m::renewal_caller_from(names{"urn:kythira:metal:host:7", "urn:other"}, "ab");
    BOOST_TEST_REQUIRE(c.has_value());
    BOOST_TEST(c->host_id == 7U);
    BOOST_TEST(c->serial_hex == "ab");
    BOOST_TEST(!m::renewal_caller_from(names{"urn:kythira:metal:host:7:service:s3_storage"}, "ab"));
    BOOST_TEST(!m::renewal_caller_from(names{"urn:kythira:metal:host:07"}, "ab"));
    BOOST_TEST(!m::renewal_caller_from(names{"urn:kythira:metal:host:0"}, "ab"));
    BOOST_TEST(!m::renewal_caller_from(
        names{"urn:kythira:metal:host:7", "urn:kythira:metal:host:8"}, "ab"));
    BOOST_TEST(!m::renewal_caller_from(names{"urn:kythira:metal:host:7"}, ""));
    BOOST_TEST(!m::renewal_caller_from(names{}, "ab"));

    world w;
    w.env.play_checks = false;
    const auto id = w.add_host();
    w.boot_role_image(id);
    const auto serial = w.enroll(id);
    // The listener prints the serial without leading zeros.
    auto printed = serial;
    while (printed.size() > 1 && printed.front() == '0') {
        printed.erase(0, 1);
    }
    const names mine{"urn:kythira:metal:host:" + std::to_string(id)};
    const std::string begin = R"({"host_id":)" + std::to_string(id) + "}";
    auto serve = [&](std::string_view method, std::string_view path, const std::string& body,
                     const names& sans, const std::string& serial_hex) {
        return m::serve_host_renewal(w.registry, w.issuer, method, path, body, sans, serial_hex,
                                     ++w.now);
    };
    BOOST_TEST(!serve("POST", "/kythira-metal/v1/boot/checks", begin, mine, printed));
    BOOST_TEST(serve("GET", m::host_renew_begin_path, begin, mine, printed)->status == 405U);
    BOOST_TEST(serve("POST", m::host_renew_begin_path, begin,
                     names{"urn:kythira:metal:host:" + std::to_string(id) + ":service:s3_storage"},
                     printed)
                   ->status == 403U);
    BOOST_TEST(serve("POST", m::host_renew_begin_path, std::string(70 * 1024, ' '), mine, printed)
                   ->status == 413U);

    const auto challenge = serve("POST", m::host_renew_begin_path, begin, mine, printed);
    BOOST_TEST_REQUIRE(challenge->status == 200U, challenge->body);
    const auto done =
        serve("POST", m::host_renew_finish_path, w.finish_body(id, *challenge), mine, printed);
    BOOST_TEST_REQUIRE(done->status == 200U, done->body);
    BOOST_TEST(w.host(id).certificate_serial == world::serial_in(done->body));
    BOOST_TEST(w.host(id).certificate_serial != serial);
}

// The simulated hosts enroll through the handler (task 8b-4): a TPM
// seeded from the host's serial, so the operator registers its EK hash
// up front, measuring the boot the registry expects. A host registered
// with another EK never gets past enrolling.
BOOST_AUTO_TEST_CASE(simulated_hosts_enroll_through_the_data_layer) {
    BOOST_TEST((m::simulated_ek_hash("SN-7") == m::simulated_ek_hash("SN-7")));
    BOOST_TEST((m::simulated_ek_hash("SN-7") != m::simulated_ek_hash("SN-8")));
    BOOST_TEST(m::simulated_ek_hash("SN-7").size() == 32U);

    world w;
    const auto handler = m::make_enrollment_handler(w.registry, w.issuer);
    w.env.play_enrollment = true;
    w.env.enroll_through = &handler;
    auto add = [&](const std::string& serial, m::bytes ek_hash, std::uint8_t mac) {
        m::register_host_command c;
        c.role = m::host_role::khold;
        char text[18];
        std::snprintf(text, sizeof(text), "02:00:00:00:0d:%02x", static_cast<unsigned>(mac));
        c.identity = {.ek_hash = std::move(ek_hash), .macs = {text}, .serial = serial};
        c.power.driver = m::power_driver::simulated;
        c.image_id = w.image;
        c.boot_node = "bn-1";
        const auto id = w.put(c).id;
        w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service});
        return id;
    };
    const auto good = add("SN-7", m::simulated_ek_hash("SN-7"), 7);
    const auto stranger = add("SN-8", m::simulated_ek_hash("someone else"), 8);
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(good).state == in_service; }));
    const auto h = w.host(good);
    BOOST_TEST(!h.certificate_serial.empty());
    BOOST_TEST(!h.ak_public.empty());
    BOOST_TEST(h.pinned_pcrs.size() == 3U);
    BOOST_TEST(w.host(stranger).state == enrolling);
    BOOST_TEST(w.host(stranger).certificate_serial.empty());
}
