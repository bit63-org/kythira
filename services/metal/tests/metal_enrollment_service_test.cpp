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

#include <openssl/evp.h>

#include <algorithm>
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

    /// As `boot_role_image` for an antikythera host whose hull-init
    /// measured `frame`, the AKPV frame its helm built, into PCR 15.
    auto boot_with_frame(std::uint64_t id, std::string_view frame) -> void {
        BOOST_TEST_REQUIRE(
            put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service}).ok());
        BOOST_TEST_REQUIRE(until([&] { return host(id).state == booting; }));
        tpm.extend(m::provisioning_pcr, bytes_of(frame));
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

/// antikythera's AKPV frame, version 3, as helm builds it for one boot.
[[maybe_unused]] auto akpv_v3(std::uint64_t server, std::uint64_t epoch, std::string_view layout)
    -> std::string {
    std::string f;
    auto le = [&f](std::uint64_t v, int n) {
        for (int i = 0; i < n; ++i) {
            f.push_back(static_cast<char>((v >> (8 * i)) & 0xFFU));
        }
    };
    f = "AKPV";
    le(3, 2);       // version
    le(1, 1);       // mailbox
    le(0, 1);       // reserved
    le(server, 8);  // server_id
    le(epoch, 8);   // boot_epoch
    le(1, 8);       // sequence_floor
    le(0, 4);       // cell_id
    le(layout.size(), 2);
    le(0, 2);  // flags, reserved
    f += layout;
    return f;
}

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
// service VM on a host whose image records no PCR 13, and bad bodies.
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
    if (m::cardless_hosts_built) {
        BOOST_TEST(a.status == 409U, a.body);
        BOOST_TEST(has(error_of(a), "records no PCR 13"), error_of(a));
    } else {
        BOOST_TEST(a.status == 403U, a.body);
        BOOST_TEST(has(error_of(a), m::cardless_hosts_off), error_of(a));
    }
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

    // Enrollment through a window is relayed the same way (task 21b).
    w2.tpm = m::simulated_tpm("window host");
    m::register_host_command c;
    c.role = m::host_role::khold;
    c.identity = {.ek_hash = m::bytes(32, 0x55), .macs = {"02:00:00:00:0c:05"}, .serial = "SN-5"};
    c.power.driver = m::power_driver::simulated;
    c.image_id = w2.image;
    c.boot_node = "bn-1";
    const auto id3 = w2.put(c).id;
    w2.put(m::open_window_command{
        .host_id = id3, .duration_ms = 60'000, .confirm_fingerprint = false});
    w2.boot_role_image(id3);
    r = post(apart, "window",
             m::encode_window_request({.host_id = id3,
                                       .mac = "02:00:00:00:0c:05",
                                       .csr_pem = w2.tpm.csr(m::host_common_name(id3))}));
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    BOOST_TEST((w2.host(id3).trust_level == m::trust::window));
    BOOST_TEST(post(apart, "other", "{}").status == 404U);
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
    // A service VM's certificate names the host and the service (task 7c).
    c = m::renewal_caller_from(names{"urn:kythira:metal:host:7:service:s3_storage"}, "ab");
    BOOST_TEST_REQUIRE(c.has_value());
    BOOST_TEST(c->host_id == 7U);
    BOOST_TEST(c->service == "s3_storage");
    BOOST_TEST(!m::renewal_caller_from(names{"urn:kythira:metal:host:7:service:khold"}, "ab"));
    BOOST_TEST(!m::renewal_caller_from(names{"urn:kythira:metal:host:7:service:"}, "ab"));
    BOOST_TEST(!m::renewal_caller_from(
        names{"urn:kythira:metal:host:7", "urn:kythira:metal:host:7:service:s3_storage"}, "ab"));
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

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
// Task 7c: an S3 service VM on a storage vm_host enrolls through the same
// calls once its host has enrolled in this boot, against the host's PCRs
// plus the PCR 13 its hull image records; its credentials stay apart from
// the host's, it renews under its own certificate, a quote of other extra
// files gets it nothing and moves the host nowhere, and the host's next
// boot clears them while a wipe revokes them.
BOOST_AUTO_TEST_CASE(an_s3_service_vm_enrolls_after_its_host_and_renews_apart_from_it) {
    world w;
    w.tpm.extend(m::extra_files_pcr, bytes_of("helm guest, storage VM and service VM images"));
    const auto expected13 = w.tpm.pcr(m::extra_files_pcr);

    // PCR 13 is a vm_host image's only, and part of what makes it the same.
    m::put_image_command hull{.name = "hull-1",
                              .role = m::host_role::vm_host,
                              .kind = m::host_kind::antikythera,
                              .s3_bucket = "images",
                              .s3_key = "hull-1.efi",
                              .digest = m::bytes(32, 8),
                              .pcr11 = w.tpm.pcr(m::image_pcr),
                              .pcr13 = expected13};
    auto bad = m::put_image_command{.name = "khold-2",
                                    .role = m::host_role::khold,
                                    .s3_bucket = "images",
                                    .s3_key = "khold-2.efi",
                                    .digest = m::bytes(32, 7),
                                    .pcr11 = m::bytes(32, 7),
                                    .pcr13 = m::bytes(32, 7)};
    auto r = w.registry.propose({.now_ms = ++w.now, .actor = "operator", .op = bad});
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(!r->ok());
    const auto image = w.put(hull).id;
    BOOST_TEST(w.put(hull).existing);
    auto other13 = hull;
    other13.pcr13 = m::bytes(32, 3);
    r = w.registry.propose({.now_ms = ++w.now, .actor = "operator", .op = other13});
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST((r->status == m::registry_status::image_exists));

    m::register_host_command c;
    c.role = m::host_role::vm_host;
    c.kind = m::host_kind::antikythera;
    c.identity = {
        .ek_hash = m::ek_hash(w.tpm.ek_public()), .macs = {"02:00:00:00:0c:02"}, .serial = "SN-2"};
    c.power.driver = m::power_driver::simulated;
    c.image_id = image;
    c.boot_node = "bn-1";
    c.layout = {.vms = {{.service = m::service_kind::s3_storage,
                         .drives = {"D2"},
                         .cpus = "10-11",
                         .memory_mib = 4096,
                         .net = "vf 0000:41:00.0/2"}},
                .mixed = false};
    // Service VMs run on a kvm host, where helm's keys are in the host's
    // TPM (task 21): its quote takes PCR 15 as hull-init measured the
    // frame (task 16).
    c.custody = m::key_custody::tpm;
    const auto id = w.put(c).id;
    const auto frame = akpv_v3(id, 5, m::render_service_vm_lines(c.layout));
    const m::bytes frame_bytes(frame.begin(), frame.end());

    // The VM's own attestation key; the EK is the host's, through hull's
    // TPM proxy, and so are the PCRs.
    const auto vm_ak = m::tpm2b_public(w.tpm.ak_public());
    auto vm_begin = [&](std::string_view service = "s3_storage") {
        return m::accept_enroll_begin(
            w.registry,
            m::encode_begin_request({.host_id = id,
                                     .ek_public = m::tpm2b_public(w.tpm.ek_public()),
                                     .ak_public = vm_ak,
                                     .service = std::string(service)}),
            "bn-1", ++w.now);
    };
    auto vm_finish_body = [&](const m::enrollment_answer& challenge, const m::bytes& sent = {}) {
        BOOST_TEST_REQUIRE(challenge.status == 200U, challenge.body);
        auto ch = m::decode_challenge(challenge.body);
        BOOST_TEST_REQUIRE(ch.ok(), ch.error());
        return m::encode_finish_request(id, w.tpm.evidence(ch.value(), id, "s3_storage"),
                                        "s3_storage", sent);
    };

    // Not before the host has enrolled in this boot.
    w.boot_with_frame(id, frame);
    auto a = vm_begin();
    BOOST_TEST(a.status == 409U, a.body);
    BOOST_TEST(has(error_of(a), "has not enrolled"), error_of(a));
    const auto host_serial = w.enroll(id);
    BOOST_TEST(w.host(id).state == checking);
    // The host's own quote took PCR 15 as hull-init measured the frame.
    BOOST_TEST((w.host(id).provisioning_pcr == w.tpm.pcr(m::provisioning_pcr)));
    BOOST_TEST((w.host(id).provisioning_pcr == m::provisioning_pcr_value(frame_bytes)));

    // A khold service VM enrolls through ak-khold, never here.
    a = vm_begin("khold");
    BOOST_TEST(a.status == 400U, a.body);

    const auto challenge = vm_begin();
    BOOST_TEST_REQUIRE(challenge.status == 200U, challenge.body);
    auto h = w.host(id);
    BOOST_TEST(h.state == checking);  // the host moves nowhere
    BOOST_TEST(!h.enrollment.has_value());
    BOOST_TEST_REQUIRE(h.service_credentials.contains(m::service_kind::s3_storage));
    const auto& session = h.service_credentials.at(m::service_kind::s3_storage).enrollment;
    BOOST_TEST_REQUIRE(session.has_value());
    BOOST_TEST((session->pcrs == std::vector<std::uint32_t>{0, 1, 2, 3, 4, 5, 6, 7, 11, 13, 15}));

    // The session survives a snapshot.
    BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
        m::registry_state_machine<> copy;
        copy.restore_from_snapshot(sm.get_state(), 1);
        BOOST_TEST((copy.host(id)->service_credentials == h.service_credentials));
        BOOST_TEST((copy.image(image)->pcr13 == expected13));
    }));

    // The VM sends the frame hull gave it (task 16): none, one for another
    // layout or server, or one its host did not attest, is refused.
    a = m::accept_enroll_finish(w.registry, w.issuer, vm_finish_body(challenge), "bn-1", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "sent no host frame"), error_of(a));
    const auto refused_frame = [&](const std::string& f, std::string_view why) {
        const auto r = m::accept_enroll_finish(
            w.registry, w.issuer, vm_finish_body(challenge, {f.begin(), f.end()}), "bn-1", ++w.now);
        BOOST_TEST(r.status == 403U, r.body);
        BOOST_TEST(has(error_of(r), why), error_of(r));
    };
    refused_frame(akpv_v3(id, 6, m::render_service_vm_lines(c.layout)), "attested in PCR 15");
    refused_frame(akpv_v3(id, 5, "service-vm-mixed\n"), "attested in PCR 15");
    BOOST_TEST(
        w.host(id).service_credentials.at(m::service_kind::s3_storage).enrollment.has_value());
    {
        // Attested but not what the record runs, or not this host's.
        auto h2 = w.host(id);
        const auto other = akpv_v3(id, 5, "service-vm-mixed\n");
        h2.provisioning_pcr = m::provisioning_pcr_value(m::bytes(other.begin(), other.end()));
        BOOST_TEST(
            has(m::service_vm_frame_fault(h2, m::bytes(other.begin(), other.end())).value_or(""),
                "is not the one its record says it runs"));
        const auto stranger = akpv_v3(id + 1, 5, m::render_service_vm_lines(c.layout));
        h2.provisioning_pcr = m::provisioning_pcr_value(m::bytes(stranger.begin(), stranger.end()));
        BOOST_TEST(has(
            m::service_vm_frame_fault(h2, m::bytes(stranger.begin(), stranger.end())).value_or(""),
            "names server"));
        BOOST_TEST(!m::service_vm_frame_fault(w.host(id), frame_bytes).has_value());
    }
    a = m::accept_enroll_finish(w.registry, w.issuer, vm_finish_body(challenge, frame_bytes),
                                "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto vm_serial = world::serial_in(a.body);
    const auto pem =
        std::string(boost::json::parse(a.body).as_object().at("certificate").as_string());
    BOOST_TEST(has(pem, "BEGIN CERTIFICATE"));
    h = w.host(id);
    BOOST_TEST(h.certificate_serial == host_serial);  // the host's own is untouched
    const auto& cred = h.service_credentials.at(m::service_kind::s3_storage);
    BOOST_TEST(cred.certificate_serial == vm_serial);
    BOOST_TEST(vm_serial != host_serial);
    BOOST_TEST((cred.ak_public == vm_ak));
    BOOST_TEST(!cred.enrollment.has_value());
    BOOST_TEST(has(h.events.back().detail, "s3_storage service VM certificate"),
               h.events.back().detail);
    BOOST_TEST(h.events.back().actor ==
               "host/" + std::to_string(id) + "/service/s3_storage via boot-node/bn-1");

    // Renewal under the VM's certificate, named by its service URI; the
    // host's certificate renews the host, never the VM.
    const std::string renew_body =
        R"({"host_id":)" + std::to_string(id) + R"(,"service":"s3_storage"})";
    const m::renewal_caller vm_caller{
        .host_id = id, .serial_hex = vm_serial, .service = "s3_storage"};
    a = m::accept_renew_begin(w.registry, renew_body,
                              {.host_id = id, .serial_hex = host_serial, .service = "s3_storage"},
                              ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    a = m::accept_renew_begin(w.registry, renew_body, {.host_id = id, .serial_hex = vm_serial},
                              ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    const auto renewal = m::accept_renew_begin(w.registry, renew_body, vm_caller, ++w.now);
    BOOST_TEST_REQUIRE(renewal.status == 200U, renewal.body);
    a = m::accept_renew_finish(w.registry, w.issuer, vm_finish_body(renewal), vm_caller, ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto vm_renewed = world::serial_in(a.body);
    BOOST_TEST(vm_renewed != vm_serial);
    h = w.host(id);
    BOOST_TEST(h.service_credentials.at(m::service_kind::s3_storage).certificate_serial ==
               vm_renewed);
    BOOST_TEST(h.certificate_serial == host_serial);

    // Other extra files in PCR 13: refused, the host left where it is.
    w.tpm.extend(m::extra_files_pcr, bytes_of("a service VM image nobody published"));
    const m::renewal_caller renewed_caller{
        .host_id = id, .serial_hex = vm_renewed, .service = "s3_storage"};
    const auto again = m::accept_renew_begin(w.registry, renew_body, renewed_caller, ++w.now);
    a = m::accept_renew_finish(w.registry, w.issuer, vm_finish_body(again), renewed_caller,
                               ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "at service VM renewal: PCR 13 is"), error_of(a));
    h = w.host(id);
    BOOST_TEST(h.state == checking);
    BOOST_TEST(h.service_credentials.at(m::service_kind::s3_storage).certificate_serial ==
               vm_renewed);

    // A wipe revokes the VM's certificate with the host's.
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == in_service; }));
    BOOST_TEST_REQUIRE(
        w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::retired}).ok());
    BOOST_TEST_REQUIRE(w.until([&] {
        const auto s = w.host(id).state;
        return s == wiping || s == retired;
    }));
    h = w.host(id);
    BOOST_TEST(h.service_credentials.empty());
    BOOST_TEST(h.provisioning_pcr.empty());  // the next boot attests its own
    BOOST_TEST((std::ranges::find(h.revoked_serials, vm_renewed) != h.revoked_serials.end()));
    BOOST_TEST((std::ranges::find(h.revoked_serials, host_serial) != h.revoked_serials.end()));
}
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
// Task 21, Requirements 6.7-6.9: where an antikythera host's helm keeps
// its keys decides how it may enroll and what trust it earns. In the
// host's TPM (helm in KVM guests through hull's proxy) it enrolls by quote
// over PCRs 0-7, 11, 13 and 15 and is `hosted_tpm`; in software it may
// open a window and enrolling with a TPM fails it; a `linux` host stays
// `tpm`. Placement reads the trust from the host's service view.
BOOST_AUTO_TEST_CASE(a_kvm_hosts_key_custody_decides_how_it_enrolls_and_its_trust) {
    world w;
    w.tpm.extend(m::extra_files_pcr, bytes_of("helm guest image"));
    const auto image = w.put(m::put_image_command{.name = "hull-1",
                                                  .role = m::host_role::vm_host,
                                                  .kind = m::host_kind::antikythera,
                                                  .s3_bucket = "images",
                                                  .s3_key = "hull-1.efi",
                                                  .digest = m::bytes(32, 8),
                                                  .pcr11 = w.tpm.pcr(m::image_pcr),
                                                  .pcr13 = w.tpm.pcr(m::extra_files_pcr)})
                           .id;
    const auto no13 = w.put(m::put_image_command{.name = "hull-0",
                                                 .role = m::host_role::vm_host,
                                                 .kind = m::host_kind::antikythera,
                                                 .s3_bucket = "images",
                                                 .s3_key = "hull-0.efi",
                                                 .digest = m::bytes(32, 6),
                                                 .pcr11 = w.tpm.pcr(m::image_pcr)})
                          .id;
    auto kvm_host = [&](m::key_custody custody, m::bytes ek_hash, std::uint64_t image_id,
                        std::string mac) {
        m::register_host_command c;
        c.cls = m::host_class::diskless;
        c.role = m::host_role::vm_host;
        c.kind = m::host_kind::antikythera;
        c.identity = {.ek_hash = std::move(ek_hash), .macs = {mac}, .serial = "SN-" + mac};
        c.power.driver = m::power_driver::simulated;
        c.image_id = image_id;
        c.boot_node = "bn-1";
        c.custody = custody;
        return w.put(c).id;
    };

    // A custody is antikythera's to report, and part of the identity.
    m::register_host_command linux_custody;
    linux_custody.identity = {.ek_hash = m::bytes(32, 0x11), .macs = {"02:00:00:00:21:09"}};
    linux_custody.power.driver = m::power_driver::simulated;
    linux_custody.custody = m::key_custody::tpm;
    auto r = w.registry.propose({.now_ms = ++w.now, .actor = "operator", .op = linux_custody});
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST((r->status == m::registry_status::invalid_parameter), r->detail);

    // Helm's keys in the host's TPM: the wider quote, then hosted_tpm.
    const auto hosted =
        kvm_host(m::key_custody::tpm, m::ek_hash(w.tpm.ek_public()), image, "02:00:00:00:21:01");
    r = w.registry.propose(
        {.now_ms = ++w.now, .actor = "operator", .op = m::open_window_command{hosted, 60'000}});
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(!r->ok());  // a window is for software custody only
    w.boot_role_image(hosted);
    const auto challenge = w.begin(hosted);
    BOOST_TEST_REQUIRE(challenge.status == 200U, challenge.body);
    const auto session = w.host(hosted).enrollment;
    BOOST_TEST_REQUIRE(session.has_value());
    BOOST_TEST((session->pcrs == std::vector<std::uint32_t>{0, 1, 2, 3, 4, 5, 6, 7, 11, 13, 15}));
    const auto a = m::accept_enroll_finish(w.registry, w.issuer, w.finish_body(hosted, challenge),
                                           "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    auto h = w.host(hosted);
    BOOST_TEST(h.state == checking);
    BOOST_TEST((h.trust_level == m::trust::hosted_tpm));
    BOOST_TEST(h.pinned_pcrs.size() == 8U);
    m::update_host_command late{.host_id = hosted, .custody = m::key_custody::software};
    r = w.registry.propose({.now_ms = ++w.now, .actor = "operator", .op = late});
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST((r->status == m::registry_status::wrong_state), r->detail);

    // The trust and the operator's flag reach the services' placement.
    auto view = m::service_view(h, nullptr);
    BOOST_TEST(view.eligible(false));
    BOOST_TEST(!view.eligible(true));
    w.put(m::update_host_command{.host_id = hosted, .allow_hosted_software = true});
    BOOST_TEST(w.host(hosted).allow_hosted_software);

    // And they survive a snapshot.
    BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
        m::registry_state_machine<> copy;
        copy.restore_from_snapshot(sm.get_state(), 1);
        BOOST_TEST((copy.host(hosted)->custody == m::key_custody::tpm));
        BOOST_TEST((copy.host(hosted)->trust_level == m::trust::hosted_tpm));
        BOOST_TEST(copy.host(hosted)->allow_hosted_software);
    }));

    // A hosted_tpm host's image must record PCR 13.
    const auto missing =
        kvm_host(m::key_custody::tpm, m::bytes(32, 0x22), no13, "02:00:00:00:21:02");
    w.boot_role_image(missing);
    auto refused = w.begin(missing);
    BOOST_TEST(refused.status == 409U, refused.body);
    BOOST_TEST(has(error_of(refused), "no PCR 13"), error_of(refused));

    // Helm's keys in software: a window may open, and a TPM enrollment,
    // which disagrees with the custody, fails the host.
    const auto soft =
        kvm_host(m::key_custody::software, m::bytes(32, 0x33), image, "02:00:00:00:21:03");
    w.put(m::open_window_command{soft, 60'000});
    w.boot_role_image(soft);
    refused = w.begin(soft);
    BOOST_TEST(refused.status == 403U, refused.body);
    BOOST_TEST(has(error_of(refused), "in software"), error_of(refused));
    h = w.host(soft);
    BOOST_TEST(h.state == failed);
    BOOST_TEST(has(h.failure_reason, "enrollment window"), h.failure_reason);
    BOOST_TEST(h.certificate_serial.empty());
    BOOST_TEST((h.trust_level == m::trust::none));

    // A linux host's TPM enrollment is plain tpm, eligible for everything.
    w.tpm = m::simulated_tpm("plain");  // its own machine
    for (const unsigned pcr : {0U, 2U, 7U}) {
        w.tpm.extend(pcr, bytes_of("firmware"));
    }
    w.tpm.extend(m::image_pcr, bytes_of("role image"));
    const auto plain = w.add_host();
    w.boot_role_image(plain);
    (void)w.enroll(plain);
    h = w.host(plain);
    BOOST_TEST((h.trust_level == m::trust::tpm));
    BOOST_TEST(m::service_view(h, nullptr).eligible(true));
}

// antikythera server-provisioning Requirement 2.5: a helm booted from its
// fleet's shared image begins with host ID 0. The data layer finds the one
// antikythera host registered with that EK, tells helm its ID in the
// challenge, and the finish under that ID issues the certificate naming it.
// A Kythira host is never found this way, and an EK no antikythera host
// is registered with is unknown. (Two hosts with one EK cannot be
// registered at all.)
BOOST_AUTO_TEST_CASE(an_antikythera_host_that_names_no_id_is_found_by_its_ek) {
    {
        // A Kythira host with the EK is not looked up: its role image
        // names it.
        world k;
        const auto id = k.add_host();
        k.boot_role_image(id);
        const auto a = k.begin(0);
        BOOST_TEST(a.status == 404U, a.body);
        BOOST_TEST(has(error_of(a), "unknown_host"), error_of(a));
        BOOST_TEST(k.host(id).state == booting);
    }
    world w;
    w.tpm.extend(m::extra_files_pcr, bytes_of("helm guest image"));
    const auto image = w.put(m::put_image_command{.name = "hull-1",
                                                  .role = m::host_role::vm_host,
                                                  .kind = m::host_kind::antikythera,
                                                  .s3_bucket = "images",
                                                  .s3_key = "hull-1.efi",
                                                  .digest = m::bytes(32, 8),
                                                  .pcr11 = w.tpm.pcr(m::image_pcr),
                                                  .pcr13 = w.tpm.pcr(m::extra_files_pcr)})
                           .id;
    auto kvm_host = [&](m::bytes ek_hash, std::string mac) {
        m::register_host_command c;
        c.cls = m::host_class::diskless;
        c.role = m::host_role::vm_host;
        c.kind = m::host_kind::antikythera;
        c.identity = {.ek_hash = std::move(ek_hash), .macs = {mac}, .serial = "SN-" + mac};
        c.power.driver = m::power_driver::simulated;
        c.image_id = image;
        c.boot_node = "bn-1";
        c.custody = m::key_custody::tpm;
        return w.put(c).id;
    };

    // Nobody is registered with this EK yet.
    auto a = w.begin(0);
    BOOST_TEST(a.status == 404U, a.body);
    BOOST_TEST(has(error_of(a), "unknown_host"), error_of(a));

    (void)kvm_host(m::bytes(32, 0x44), "02:00:00:00:22:02");
    const auto id = kvm_host(m::ek_hash(w.tpm.ek_public()), "02:00:00:00:22:01");
    w.boot_role_image(id);
    const auto challenge = w.begin(0);
    BOOST_TEST_REQUIRE(challenge.status == 200U, challenge.body);
    auto c = m::decode_challenge(challenge.body);
    BOOST_TEST_REQUIRE(c.ok(), c.error());
    BOOST_TEST(c.value().host_id == id);
    BOOST_TEST(w.host(id).state == enrolling);

    a = m::accept_enroll_finish(w.registry, w.issuer, w.finish_body(id, challenge), "bn-1",
                                ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto pem =
        std::string(boost::json::parse(a.body).as_object().at("certificate").as_string());
    BOOST_TEST(has(pem, "BEGIN CERTIFICATE"));
    BOOST_TEST(w.host(id).state == checking);
    BOOST_TEST(w.host(id).certificate_serial == world::serial_in(a.body));

    // A begin that names its host gets no ID back: it knows it.
    const auto named = w.begin(id);
    BOOST_TEST_REQUIRE(named.status == 200U, named.body);
    BOOST_TEST(!has(named.body, "host_id"));
}
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

// The challenge's host_id is optional and positive.
BOOST_AUTO_TEST_CASE(a_challenge_carries_a_found_host_id_only_when_positive) {
    m::tpm_challenge c{.id_object = bytes_of("id"),
                       .encrypted_secret = bytes_of("secret"),
                       .nonce = m::bytes(32, 3),
                       .pcrs = {0, 11},
                       .host_id = 9};
    auto d = m::decode_challenge(m::encode_challenge(c, std::chrono::seconds{600}));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST(d.value().host_id == 9U);
    c.host_id = 0;
    const auto body = m::encode_challenge(c, std::chrono::seconds{600});
    BOOST_TEST(!has(body, "host_id"));
    BOOST_TEST(m::decode_challenge(body).value().host_id == 0U);
    auto zero = boost::json::parse(body).as_object();
    zero["host_id"] = 0;
    BOOST_TEST(!m::decode_challenge(boost::json::serialize(zero)).ok());
}

// Task 21b: a host the operator opened a window for enrolls with only a
// CSR from one of its MACs, the window is used up, and the certificate's
// trust says how it enrolled; it renews over mutual TLS for the same key.
BOOST_AUTO_TEST_CASE(a_host_enrolls_through_its_window_and_renews_for_the_same_key) {
    world w;
    const auto id = w.add_host();
    const auto cn = m::host_common_name(id);
    const auto body = [&](std::string mac, std::string csr) {
        return m::encode_window_request({.host_id = id, .mac = std::move(mac), .csr_pem = csr});
    };
    const auto mac = std::string("02:00:00:00:0c:01");

    // No window: refused, whatever the host's state.
    w.boot_role_image(id);
    auto a =
        m::accept_window_enroll(w.registry, w.issuer, body(mac, w.tpm.csr(cn)), "bn-1", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "no enrollment window"), error_of(a));
    BOOST_TEST(w.host(id).state == booting);

    w.put(m::open_window_command{id, 60'000});
    // Another MAC, another host's name, another boot node: refused, and
    // nothing moves.
    a = m::accept_window_enroll(w.registry, w.issuer, body("02:00:00:00:0c:99", w.tpm.csr(cn)),
                                "bn-1", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    a = m::accept_window_enroll(w.registry, w.issuer,
                                body(mac, w.tpm.csr(m::host_common_name(id + 1))), "bn-1", ++w.now);
    BOOST_TEST(a.status == 400U, a.body);
    a = m::accept_window_enroll(w.registry, w.issuer, body(mac, w.tpm.csr(cn)), "bn-2", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(w.host(id).state == booting);

    // The operator has not confirmed the key yet (Requirement 6.2): the
    // host is told its fingerprint, to show on its console, and nothing
    // moves.
    auto spki = m::check_csr(w.tpm.csr(cn), cn);
    BOOST_TEST_REQUIRE(spki.ok(), spki.error());
    const auto fingerprint = m::key_fingerprint(spki.value().spki);
    a = m::accept_window_enroll(w.registry, w.issuer, body(mac, w.tpm.csr(cn)), "bn-1", ++w.now);
    BOOST_TEST(a.status == 409U, a.body);
    BOOST_TEST(has(error_of(a), "awaiting_confirmation"), error_of(a));
    BOOST_TEST(has(error_of(a), fingerprint), error_of(a));
    BOOST_TEST(w.host(id).state == booting);

    // A fingerprint confirmed for another key keeps this one out: a
    // machine that only claims the MAC gets nothing.
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> other(EVP_EC_gen("P-256"),
                                                                    &EVP_PKEY_free);
    w.put(m::confirm_window_command{.host_id = id, .fingerprint = fingerprint});
    a = m::accept_window_enroll(w.registry, w.issuer, body(mac, w.tpm.csr(cn, other.get())), "bn-1",
                                ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "not the one the operator confirmed"), error_of(a));
    BOOST_TEST(w.host(id).state == booting);
    BOOST_TEST(w.host(id).window_fingerprint == fingerprint);

    // Through the boot surface's handler, as a boot node relays it.
    const auto handler = m::make_enrollment_handler(w.registry, w.issuer);
    auto relayed = handler("window", body(mac, w.tpm.csr(cn)), "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(relayed.has_value());
    BOOST_TEST_REQUIRE(relayed->first == 200U, relayed->second);
    auto h = w.host(id);
    BOOST_TEST(h.state == checking);
    BOOST_TEST((h.trust_level == m::trust::window));
    BOOST_TEST(h.window_expires_ms == 0);
    BOOST_TEST(!h.window_confirm);
    BOOST_TEST(h.window_fingerprint.empty());
    BOOST_TEST(h.ak_public.empty());
    const auto serial = world::serial_in(relayed->second);
    BOOST_TEST(m::same_serial(h.certificate_serial, serial));

    // Renewal: the CSR must be for the key the presented certificate holds.
    const std::vector<std::string> sans{"urn:kythira:metal:host:" + std::to_string(id)};
    auto renew = [&](const std::string& csr, std::string_view key, std::string_view presented) {
        return m::serve_host_renewal(w.registry, w.issuer, "POST", m::host_renew_window_path,
                                     m::encode_window_renew_request(csr), sans, presented, ++w.now,
                                     key);
    };
    auto r = renew(w.tpm.csr(cn, other.get()), fingerprint, serial);
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->status == 403U, r->body);
    BOOST_TEST(has(error_of(*r), "Requirement 6.8"), error_of(*r));
    r = renew(w.tpm.csr(cn), fingerprint, "01");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->status == 403U, r->body);
    r = renew(w.tpm.csr(cn), fingerprint, serial);
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST_REQUIRE(r->status == 200U, r->body);
    h = w.host(id);
    BOOST_TEST(m::same_serial(h.certificate_serial, world::serial_in(r->body)));
    BOOST_TEST((h.trust_level == m::trust::window));

    // The window was used up: the host enrolls through it again only once
    // the operator opens another.
    a = m::accept_window_enroll(w.registry, w.issuer, body(mac, w.tpm.csr(cn)), "bn-1", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    auto late = w.registry.propose(
        {.now_ms = ++w.now,
         .actor = "operator",
         .op = m::confirm_window_command{.host_id = id, .fingerprint = fingerprint}});
    BOOST_TEST_REQUIRE(late.has_value());
    BOOST_TEST((late->status == m::registry_status::wrong_state), late->detail);

    // A TPM-enrolled host renews with a quote, never through the window path.
    w.tpm = m::simulated_tpm("tpm host");
    for (const unsigned pcr : {0U, 2U, 7U}) {
        w.tpm.extend(pcr, bytes_of("firmware"));
    }
    w.tpm.extend(m::image_pcr, bytes_of("role image"));
    m::register_host_command c;
    c.role = m::host_role::khold;
    c.identity = {
        .ek_hash = m::ek_hash(w.tpm.ek_public()), .macs = {"02:00:00:00:0c:02"}, .serial = "SN-2"};
    c.power.driver = m::power_driver::simulated;
    c.image_id = w.image;
    c.boot_node = "bn-1";
    const auto quoted = w.put(c).id;
    w.boot_role_image(quoted);
    const auto quoted_serial = w.enroll(quoted);
    const auto quoted_cn = m::host_common_name(quoted);
    auto quoted_spki = m::check_csr(w.tpm.csr(quoted_cn), quoted_cn);
    BOOST_TEST_REQUIRE(quoted_spki.ok());
    r = m::serve_host_renewal(w.registry, w.issuer, "POST", m::host_renew_window_path,
                              m::encode_window_renew_request(w.tpm.csr(quoted_cn)),
                              {"urn:kythira:metal:host:" + std::to_string(quoted)}, quoted_serial,
                              ++w.now, m::key_fingerprint(quoted_spki.value().spki));
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->status == 403U, r->body);
    BOOST_TEST(has(error_of(*r), "fresh quote"), error_of(*r));
}

// az-cold-start task 10 (Requirement 9.2): a host that booted again while
// enrolled (a power loss; its copy on the drive) enrolls again by the same
// attested path and keeps its state. A quote of a changed boot cordons it,
// as at renewal; the old certificate renews no more.
BOOST_AUTO_TEST_CASE(an_enrolled_host_that_booted_again_enrolls_in_place) {
    world w;
    const auto id = w.add_host();
    w.boot_role_image(id);
    const auto serial = w.enroll(id);
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == in_service; }));
    const auto version = w.host(id).version;

    const auto challenge = w.begin(id);
    BOOST_TEST_REQUIRE(challenge.status == 200U, challenge.body);
    auto h = w.host(id);
    BOOST_TEST(h.state == in_service);
    BOOST_TEST_REQUIRE(h.enrollment.has_value());
    BOOST_TEST(!h.enrollment->renewal);

    // Only its own boot node relays the finish too.
    auto a = m::accept_enroll_finish(w.registry, w.issuer, w.finish_body(id, challenge), "bn-2",
                                     ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    a = m::accept_enroll_finish(w.registry, w.issuer, w.finish_body(id, challenge), "bn-1",
                                ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto again = world::serial_in(a.body);
    BOOST_TEST(again != serial);
    h = w.host(id);
    BOOST_TEST(h.state == in_service);
    BOOST_TEST(h.certificate_serial == again);
    BOOST_TEST((h.ak_public == m::tpm2b_public(w.tpm.ak_public())));
    BOOST_TEST(!h.enrollment.has_value());
    BOOST_TEST(h.version > version);
    BOOST_TEST_REQUIRE(!h.events.empty());
    BOOST_TEST(has(h.events.back().detail, "enrolled again, certificate " + again),
               h.events.back().detail);

    // The certificate it held before renews no more; the new one does.
    const std::string renew_begin = R"({"host_id":)" + std::to_string(id) + "}";
    a = m::accept_renew_begin(w.registry, renew_begin, {.host_id = id, .serial_hex = serial},
                              ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    a = m::accept_renew_begin(w.registry, renew_begin, {.host_id = id, .serial_hex = again},
                              ++w.now);
    BOOST_TEST(a.status == 200U, a.body);

    // Firmware changed while it was off: cordoned, no certificate.
    w.tpm.extend(0, bytes_of("firmware the registry never saw"));
    a = m::accept_enroll_finish(w.registry, w.issuer, w.finish_body(id, w.begin(id)), "bn-1",
                                ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    BOOST_TEST(has(error_of(a), "attestation at enrollment: PCR 0 is"), error_of(a));
    h = w.host(id);
    BOOST_TEST(h.state == cordoned);
    BOOST_TEST(h.certificate_serial == again);
}

// Requirement 9.3: a host that enrolled through a window and holds a
// certificate gets another window from the operator and enrolls through it
// in place; a TPM host gets no window once enrolled.
BOOST_AUTO_TEST_CASE(a_window_host_enrolls_again_through_a_new_window_in_place) {
    world w;
    const auto id = w.add_host();
    const auto cn = m::host_common_name(id);
    const auto mac = std::string("02:00:00:00:0c:01");
    const auto body = [&] {
        return m::encode_window_request({.host_id = id, .mac = mac, .csr_pem = w.tpm.csr(cn)});
    };
    w.boot_role_image(id);
    w.put(
        m::open_window_command{.host_id = id, .duration_ms = 60'000, .confirm_fingerprint = false});
    auto a = m::accept_window_enroll(w.registry, w.issuer, body(), "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto first = world::serial_in(a.body);
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(id).state == in_service; }));

    // No window: refused, and the host keeps what it has.
    a = m::accept_window_enroll(w.registry, w.issuer, body(), "bn-1", ++w.now);
    BOOST_TEST(a.status == 403U, a.body);
    w.put(
        m::open_window_command{.host_id = id, .duration_ms = 60'000, .confirm_fingerprint = false});
    BOOST_TEST(w.host(id).window_expires_ms > 0);
    a = m::accept_window_enroll(w.registry, w.issuer, body(), "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto again = world::serial_in(a.body);
    BOOST_TEST(!m::same_serial(again, first));
    auto h = w.host(id);
    BOOST_TEST(h.state == in_service);
    BOOST_TEST(m::same_serial(h.certificate_serial, again));
    BOOST_TEST((h.trust_level == m::trust::window));
    BOOST_TEST(h.window_expires_ms == 0);
    BOOST_TEST(h.ak_public.empty());

    // A TPM host, once enrolled, quotes: the operator opens no window.
    w.tpm = m::simulated_tpm("tpm host");
    for (const unsigned pcr : {0U, 2U, 7U}) {
        w.tpm.extend(pcr, bytes_of("firmware"));
    }
    w.tpm.extend(m::image_pcr, bytes_of("role image"));
    m::register_host_command c;
    c.role = m::host_role::khold;
    c.identity = {
        .ek_hash = m::ek_hash(w.tpm.ek_public()), .macs = {"02:00:00:00:0c:02"}, .serial = "SN-2"};
    c.power.driver = m::power_driver::simulated;
    c.image_id = w.image;
    c.boot_node = "bn-1";
    const auto quoted = w.put(c).id;
    w.boot_role_image(quoted);
    (void)w.enroll(quoted);
    const auto r = w.registry.propose(
        {.now_ms = ++w.now, .actor = "operator", .op = m::open_window_command{quoted, 60'000}});
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST((r->status == m::registry_status::wrong_state), r->detail);
}

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
// An antikythera host whose helm keeps its keys in software enrolls only
// through a window, and is hosted_software, which placement asks for.
BOOST_AUTO_TEST_CASE(a_software_custody_kvm_host_enrolls_through_a_window_as_hosted_software) {
    world w;
    w.tpm.extend(m::extra_files_pcr, bytes_of("helm guest image"));
    const auto image = w.put(m::put_image_command{.name = "hull-1",
                                                  .role = m::host_role::vm_host,
                                                  .kind = m::host_kind::antikythera,
                                                  .s3_bucket = "images",
                                                  .s3_key = "hull-1.efi",
                                                  .digest = m::bytes(32, 8),
                                                  .pcr11 = w.tpm.pcr(m::image_pcr),
                                                  .pcr13 = w.tpm.pcr(m::extra_files_pcr)})
                           .id;
    m::register_host_command c;
    c.cls = m::host_class::diskless;
    c.role = m::host_role::vm_host;
    c.kind = m::host_kind::antikythera;
    c.identity = {.ek_hash = m::bytes(32, 0x44), .macs = {"02:00:00:00:21:04"}, .serial = "SN-4"};
    c.power.driver = m::power_driver::simulated;
    c.image_id = image;
    c.boot_node = "bn-1";
    c.custody = m::key_custody::software;
    const auto id = w.put(c).id;
    // The operator may open a window that needs no confirmation.
    w.put(
        m::open_window_command{.host_id = id, .duration_ms = 60'000, .confirm_fingerprint = false});
    w.boot_role_image(id);
    const auto cn = m::host_common_name(id);
    const auto a = m::accept_window_enroll(
        w.registry, w.issuer,
        m::encode_window_request(
            {.host_id = id, .mac = "02:00:00:00:21:04", .csr_pem = w.tpm.csr(cn)}),
        "bn-1", ++w.now);
    BOOST_TEST_REQUIRE(a.status == 200U, a.body);
    const auto h = w.host(id);
    BOOST_TEST(h.state == checking);
    BOOST_TEST((h.trust_level == m::trust::hosted_software));
    const auto view = m::service_view(h, nullptr);
    BOOST_TEST(!view.eligible(false));  // until the operator allows it
    BOOST_TEST(!view.eligible(true));
}
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

#if !KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
// antikythera's cardless-host-option, Requirement 3.2: a build without
// cardless hosts refuses to enroll a host whose helm runs on the host
// (a hosted key custody, or a helm that reported profile kvm), by quote
// or through a window, naming the option, and records nothing. A host
// with helm on a card enrolls as before (the cases above).
BOOST_AUTO_TEST_CASE(a_build_without_cardless_hosts_refuses_to_enroll_one) {
    world w;
    const auto image = w.put(m::put_image_command{.name = "hull-1",
                                                  .role = m::host_role::vm_host,
                                                  .kind = m::host_kind::antikythera,
                                                  .s3_bucket = "images",
                                                  .s3_key = "hull-1.efi",
                                                  .digest = m::bytes(32, 8),
                                                  .pcr11 = w.tpm.pcr(m::image_pcr),
                                                  .pcr13 = w.tpm.pcr(m::extra_files_pcr)})
                           .id;
    auto antikythera_host = [&](m::key_custody custody, std::uint8_t ek, std::string mac) {
        m::register_host_command c;
        c.cls = m::host_class::diskless;
        c.role = m::host_role::vm_host;
        c.kind = m::host_kind::antikythera;
        c.identity = {.ek_hash = m::bytes(32, ek), .macs = {mac}, .serial = "SN-" + mac};
        c.power.driver = m::power_driver::simulated;
        c.image_id = image;
        c.boot_node = "bn-1";
        c.custody = custody;
        return w.put(c).id;
    };
    const auto refused = [](const m::enrollment_answer& a) {
        BOOST_TEST(a.status == 403U, a.body);
        BOOST_TEST(has(error_of(a), m::cardless_hosts_off), error_of(a));
    };

    // Helm's keys in the host's TPM: no TPM enrollment, nothing moves.
    const auto hosted = antikythera_host(m::key_custody::tpm, 0x51, "02:00:00:00:31:01");
    w.boot_role_image(hosted);
    refused(w.begin(hosted));
    auto h = w.host(hosted);
    BOOST_TEST(h.state == booting);
    BOOST_TEST(!h.enrollment.has_value());
    BOOST_TEST((h.trust_level == m::trust::none));

    // In software: no window enrollment either.
    const auto soft = antikythera_host(m::key_custody::software, 0x52, "02:00:00:00:31:02");
    w.put(m::open_window_command{
        .host_id = soft, .duration_ms = 60'000, .confirm_fingerprint = false});
    w.boot_role_image(soft);
    refused(m::accept_window_enroll(
        w.registry, w.issuer,
        m::encode_window_request({.host_id = soft,
                                  .mac = "02:00:00:00:31:02",
                                  .csr_pem = w.tpm.csr(m::host_common_name(soft))}),
        "bn-1", ++w.now));
    BOOST_TEST(w.host(soft).certificate_serial.empty());
    BOOST_TEST((w.host(soft).trust_level == m::trust::none));

    // A host the operator registered as a card host whose helm says it
    // runs on the host (profile kvm).
    const auto reported = antikythera_host(m::key_custody::none, 0x53, "02:00:00:00:31:03");
    w.boot_role_image(reported);
    w.put(m::report_helm_command{.host_id = reported,
                                 .report = {.profile = "kvm", .custody = m::key_custody::tpm}});
    refused(w.begin(reported));
    BOOST_TEST(w.host(reported).state == booting);

    // A service VM is refused whatever its host.
    refused(m::accept_enroll_begin(
        w.registry,
        m::encode_begin_request({.host_id = hosted,
                                 .ek_public = m::tpm2b_public(w.tpm.ek_public()),
                                 .ak_public = m::tpm2b_public(w.tpm.ak_public()),
                                 .service = "s3_storage"}),
        "bn-1", ++w.now));
}
#endif  // !KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
