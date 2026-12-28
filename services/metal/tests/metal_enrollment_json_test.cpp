// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 8: the enrollment messages as JSON. A simulated host enrolls end
// to end through the encoders and decoders (what the boot layer of task 5
// and antikythera's helm put on the wire), and the decoders refuse
// unknown, missing and mistyped fields, bad base64 and oversized bodies.

#define BOOST_TEST_MODULE metal_enrollment_json_test

#include <boost/test/unit_test.hpp>

#include "metal_tpm_test_util.hpp"

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/simulated_tpm.hpp>

#include <string>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace mt = kythira::metal::test;

namespace {
const auto t0 = m::clock_type::time_point{} + std::chrono::hours(24 * 365 * 56);
}

BOOST_AUTO_TEST_CASE(base64_is_strict) {
    const t2::bytes data{0x00, 0xff, 0x10, 0x20};
    const auto text = m::base64_encode(data);
    BOOST_TEST(text == "AP8QIA==");
    BOOST_TEST(*m::base64_decode(text) == data);
    BOOST_TEST(m::base64_decode("").ok());
    BOOST_TEST(!m::base64_decode("AP8QIA=").ok());
    BOOST_TEST(!m::base64_decode("AP8Q IA=").ok());
    BOOST_TEST(!m::base64_decode("AP8QIA=A").ok());
    BOOST_TEST(!m::base64_decode("AP8QIB==").ok());  // non-canonical trailing bits
    BOOST_TEST(!m::base64_decode("AP-QIA==").ok());  // base64url alphabet
    BOOST_TEST(!m::base64_decode("=AAA").ok());
}

BOOST_AUTO_TEST_CASE(simulated_host_enrolls_over_json) {
    m::simulated_tpm tpm;
    tpm.extend(m::image_pcr, t2::bytes{'u', 'k', 'i'});
    const m::registered_host host{11, m::host_kind::antikythera, m::ek_hash(tpm.ek_public())};
    m::pcr_policy policy;
    policy.image[m::image_pcr] = tpm.pcr(m::image_pcr);

    // Host -> boot layer.
    const auto begin_body = m::encode_begin_request(
        {11, m::tpm2b_public(tpm.ek_public()), m::tpm2b_public(tpm.ak_public())});
    const auto begin = m::decode_begin_request(begin_body);
    BOOST_REQUIRE_MESSAGE(begin.ok(), begin.error());
    BOOST_TEST(begin->host_id == 11U);
    auto begun = m::begin_tpm_enrollment(host, begin->ek_public, begin->ak_public, policy, t0);
    BOOST_REQUIRE(begun.ok());

    // Boot layer -> host.
    const auto challenge_body = m::encode_challenge(begun->first, m::session_lifetime);
    const auto challenge = m::decode_challenge(challenge_body);
    BOOST_REQUIRE_MESSAGE(challenge.ok(), challenge.error());
    BOOST_TEST(challenge->pcrs == begun->first.pcrs);

    // Host -> boot layer.
    const auto finish_body = m::encode_finish_request(11, tpm.evidence(*challenge, 11));
    const auto finish = m::decode_finish_request(finish_body);
    BOOST_REQUIRE_MESSAGE(finish.ok(), finish.error());
    const auto v = m::finish_tpm_enrollment(begun->second, finish->evidence, policy, t0);
    BOOST_TEST(v.accepted(), v.failure);

    // A renewal challenge has no credential and decodes as one.
    auto renew = m::begin_renewal(11, v.ak_public, policy, t0);
    const auto renew_challenge =
        m::decode_challenge(m::encode_challenge(renew->first, m::session_lifetime));
    BOOST_REQUIRE(renew_challenge.ok());
    BOOST_TEST(renew_challenge->id_object.empty());
    const auto renew_finish =
        m::decode_finish_request(m::encode_finish_request(11, tpm.evidence(*renew_challenge, 11)));
    BOOST_REQUIRE(renew_finish.ok());
    BOOST_TEST(renew_finish->evidence.credential.empty());
}

BOOST_AUTO_TEST_CASE(swtpm_vectors_round_trip_through_json) {
    const auto e = mt::vector_evidence();
    const auto back = m::decode_finish_request(m::encode_finish_request(7, e));
    BOOST_REQUIRE_MESSAGE(back.ok(), back.error());
    BOOST_TEST(back->evidence.quote_attest == e.quote_attest);
    BOOST_TEST(back->evidence.certify_signature == e.certify_signature);
    BOOST_TEST(back->evidence.pcr_values == e.pcr_values);
    BOOST_TEST(back->evidence.csr_pem == e.csr_pem);
}

BOOST_AUTO_TEST_CASE(decoders_refuse_malformed_bodies) {
    BOOST_TEST(!m::decode_begin_request("[]").ok());
    BOOST_TEST(!m::decode_begin_request("{").ok());
    BOOST_TEST(
        !m::decode_begin_request(R"({"host_id":1,"ek_public":"AA==","ak_public":"AA==","x":1})")
             .ok());
    BOOST_TEST(!m::decode_begin_request(R"({"host_id":1,"ek_public":"AA=="})").ok());
    BOOST_TEST(
        !m::decode_begin_request(R"({"host_id":-1,"ek_public":"AA==","ak_public":"AA=="})").ok());
    BOOST_TEST(
        !m::decode_begin_request(R"({"host_id":"1","ek_public":"AA==","ak_public":"AA=="})").ok());
    BOOST_TEST(
        !m::decode_begin_request(R"({"host_id":1,"ek_public":"A","ak_public":"AA=="})").ok());
    BOOST_TEST(
        m::decode_begin_request(R"({"host_id":1,"ek_public":"AA==","ak_public":"AA=="})").ok());
    BOOST_TEST(!m::decode_begin_request(std::string(m::max_enrollment_body + 1, ' ')).ok());

    const auto good = m::encode_finish_request(7, mt::vector_evidence());
    BOOST_TEST(m::decode_finish_request(good).ok());
    auto bad = good;
    bad.replace(bad.find("\"pcrs\":{\"0\""), 11, "\"pcrs\":{\"00\"");
    BOOST_TEST(!m::decode_finish_request(bad).ok());
    bad = good;
    bad.replace(bad.find("\"attest\""), 8, "\"attestx\"");
    BOOST_TEST(!m::decode_finish_request(bad).ok());
    BOOST_TEST(!m::decode_challenge(R"({"nonce":"AA==","pcrs":[0,24],"expires_in":1})").ok());
    BOOST_TEST(
        !m::decode_challenge(R"({"nonce":"AA==","id_object":"AA==","pcrs":[0],"expires_in":1})")
             .ok());
    // Deeply nested input is refused before it costs anything.
    BOOST_TEST(!m::decode_begin_request(std::string(100, '[') + std::string(100, ']')).ok());
}

// Task 21b: the window bodies round-trip, and refuse what they must.
BOOST_AUTO_TEST_CASE(window_bodies_round_trip_and_refuse_malformed_ones) {
    const m::window_request w{.host_id = 7, .mac = "02:00:00:00:00:07", .csr_pem = "PEM"};
    const auto decoded = m::decode_window_request(m::encode_window_request(w));
    BOOST_TEST_REQUIRE(decoded.ok(), decoded.error());
    BOOST_TEST((decoded.value() == w));
    BOOST_TEST(!m::decode_window_request(R"({"host_id":0,"mac":"m","csr":"c"})").ok());
    BOOST_TEST(!m::decode_window_request(R"({"host_id":7,"csr":"c"})").ok());
    BOOST_TEST(!m::decode_window_request(R"({"host_id":7,"mac":"m","csr":"c","x":1})").ok());
    BOOST_TEST(
        !m::decode_window_request(
             m::encode_window_request(
                 {.host_id = 7, .mac = "m", .csr_pem = std::string(m::max_csr_pem + 1, 'a')}))
             .ok());
    const auto renew = m::decode_window_renew_request(m::encode_window_renew_request("PEM"));
    BOOST_TEST_REQUIRE(renew.ok(), renew.error());
    BOOST_TEST(renew.value() == "PEM");
    BOOST_TEST(!m::decode_window_renew_request(R"({})").ok());
    BOOST_TEST(!m::decode_window_renew_request(R"({"csr":1})").ok());
}

// Task 16: a service VM's finish carries the AKPV frame hull gave it; a
// host's never does, and no frame is longer than an AKPV frame can be.
BOOST_AUTO_TEST_CASE(a_service_vms_finish_carries_its_hosts_frame) {
    m::tpm_evidence e;
    e.quote_attest = {1};
    e.quote_signature = {1};
    e.key_public = {1};
    e.certify_attest = {1};
    e.certify_signature = {1};
    e.csr_pem = "x";
    const m::bytes frame{'A', 'K', 'P', 'V', 3, 0};
    auto f = m::decode_finish_request(m::encode_finish_request(9, e, "s3_storage", frame));
    BOOST_REQUIRE_MESSAGE(f.ok(), f.error());
    BOOST_TEST((f->host_frame == frame));
    BOOST_TEST(
        m::decode_finish_request(m::encode_finish_request(9, e, "s3_storage"))->host_frame.empty());
    BOOST_TEST(!m::decode_finish_request(m::encode_finish_request(9, e, {}, frame)).ok());
    const m::bytes huge(m::max_host_frame + 1, 0x20);
    BOOST_TEST(!m::decode_finish_request(m::encode_finish_request(9, e, "s3_storage", huge)).ok());
    const m::bytes largest(m::max_host_frame, 0x20);
    BOOST_TEST(
        m::decode_finish_request(m::encode_finish_request(9, e, "s3_storage", largest)).ok());
}
