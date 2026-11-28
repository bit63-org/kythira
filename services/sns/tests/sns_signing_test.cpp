// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// SNS message signatures (`.kiro/specs/sns-compatible-notifications/` task
// 7, Requirements 7.1-7.3): every signed document recorded from real SNS
// (tests/evidence/deliveries/) verifies against its saved certificate over
// the string to sign built here, versions 1 and 2; generated keys sign and
// verify, and fail on the wrong version or a changed byte; PEM round
// trips; and the keyring signs with its newest key, serves a replaced
// key's certificate through the overlap, then forgets it, and answers the
// front end's unsigned certificate GETs.

#define BOOST_TEST_MODULE sns_signing_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_signing.hpp>

#include <boost/json.hpp>

#include <ctime>
#include <fstream>
#include <sstream>
#include <string>

#ifndef SNS_DELIVERIES_JSON
#error "SNS_DELIVERIES_JSON must name evidence/deliveries/deliveries.json"
#endif

namespace sns = kythira::sns;

namespace {

auto recording() -> const boost::json::object& {
    static const boost::json::object doc = [] {
        std::ifstream in(SNS_DELIVERIES_JSON);
        std::stringstream ss;
        ss << in.rdbuf();
        return boost::json::parse(ss.str()).as_object();
    }();
    return doc;
}

/// `2026-11-18T17:52:56.583Z` back to milliseconds.
auto parse_timestamp(std::string_view s) -> std::int64_t {
    std::tm tm{};
    tm.tm_year = std::stoi(std::string(s.substr(0, 4))) - 1900;
    tm.tm_mon = std::stoi(std::string(s.substr(5, 2))) - 1;
    tm.tm_mday = std::stoi(std::string(s.substr(8, 2)));
    tm.tm_hour = std::stoi(std::string(s.substr(11, 2)));
    tm.tm_min = std::stoi(std::string(s.substr(14, 2)));
    tm.tm_sec = std::stoi(std::string(s.substr(17, 2)));
    const auto ms = std::stoi(std::string(s.substr(20, 3)));
    return static_cast<std::int64_t>(timegm(&tm)) * 1000 + ms;
}

auto str(const boost::json::object& o, std::string_view k) -> std::string {
    return std::string(o.at(k).as_string());
}

constexpr std::int64_t k_now_s = 1'763'467'200;

}  // namespace

BOOST_AUTO_TEST_CASE(every_recorded_signature_verifies) {
    const auto& certs = recording().at("certificates").as_object();
    int checked = 0;
    int v2 = 0;
    for (const auto& dv : recording().at("deliveries").as_array()) {
        const auto& d = dv.as_object();
        const auto& h = d.at("headers").as_object();
        if (const auto* raw = h.if_contains("x-amz-sns-rawdelivery");
            raw != nullptr && raw->as_string() == "true") {
            continue;
        }
        const auto m = boost::json::parse(d.at("body").as_string()).as_object();
        std::string data;
        if (str(m, "Type") == "Notification") {
            sns::notification_fields f;
            f._message = str(m, "Message");
            f._message_id = str(m, "MessageId");
            if (m.contains("Subject")) {
                f._subject = str(m, "Subject");
            }
            f._timestamp_ms = parse_timestamp(str(m, "Timestamp"));
            f._topic_arn = str(m, "TopicArn");
            data = sns::string_to_sign(f);
        } else {
            sns::confirmation_fields f;
            f._type = str(m, "Type");
            f._message = str(m, "Message");
            f._message_id = str(m, "MessageId");
            f._subscribe_url = str(m, "SubscribeURL");
            f._timestamp_ms = parse_timestamp(str(m, "Timestamp"));
            f._token = str(m, "Token");
            f._topic_arn = str(m, "TopicArn");
            data = sns::string_to_sign(f);
        }
        const auto cert = str(certs, str(m, "SigningCertURL"));
        const auto version = str(m, "SignatureVersion");
        BOOST_TEST(sns::verify_signature(cert, data, str(m, "Signature"), version),
                   d.at("label").as_string().c_str());
        // The other version's digest does not verify it.
        BOOST_TEST(
            !sns::verify_signature(cert, data, str(m, "Signature"), version == "1" ? "2" : "1"));
        ++checked;
        v2 += version == "2" ? 1 : 0;
    }
    BOOST_TEST(checked >= 9);
    BOOST_TEST(v2 >= 1);
}

BOOST_AUTO_TEST_CASE(generated_keys_sign_and_round_trip) {
    const auto k = sns::signing_key::generate("sns.kythira.test", k_now_s);
    BOOST_TEST(k.id().size() == 32U);
    BOOST_TEST(k.certificate_pem().starts_with("-----BEGIN CERTIFICATE-----"));
    for (const std::string v : {"1", "2"}) {
        const auto sig = k.sign("Message\nhi\n", v);
        BOOST_TEST(sns::verify_signature(k.certificate_pem(), "Message\nhi\n", sig, v));
        BOOST_TEST(!sns::verify_signature(k.certificate_pem(), "Message\nhI\n", sig, v));
    }
    BOOST_TEST(!sns::verify_signature(k.certificate_pem(), "x", "not base64!", "1"));
    BOOST_CHECK_THROW(static_cast<void>(k.sign("x", "3")), std::runtime_error);

    const auto back = sns::signing_key::from_pem(k.private_key_pem(), k.certificate_pem());
    BOOST_TEST(back.id() == k.id());
    BOOST_TEST(sns::verify_signature(k.certificate_pem(), "d", back.sign("d", "2"), "2"));
    const auto other = sns::signing_key::generate("other", k_now_s);
    BOOST_CHECK_THROW(
        static_cast<void>(sns::signing_key::from_pem(other.private_key_pem(), k.certificate_pem())),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(the_keyring_rotates_with_an_overlap) {
    sns::signing_keyring ring({._cert_base_url = "https://sns.kythira.test/", ._overlap_ms = 1000});
    sns::topic_record t;
    sns::notification_fields f;
    f._message = "m";
    BOOST_TEST(!ring.sign(t, f));

    const auto k1 = sns::signing_key::generate("a", k_now_s);
    const auto k2 = sns::signing_key::generate("b", k_now_s);
    ring.add(k1, 10'000);
    auto s = ring.sign(t, f);
    BOOST_REQUIRE(s);
    BOOST_TEST(s->_version == "1");
    BOOST_TEST(s->_signing_cert_url ==
               "https://sns.kythira.test/SimpleNotificationService-" + k1.id() + ".pem");

    ring.add(k2, 20'000);
    t._attributes["SignatureVersion"] = "2";
    s = ring.sign(t, f);
    BOOST_REQUIRE(s);
    BOOST_TEST(s->_version == "2");
    BOOST_TEST(s->_signing_cert_url.find(k2.id()) != std::string::npos);
    BOOST_TEST(
        sns::verify_signature(k2.certificate_pem(), sns::string_to_sign(f), s->_signature, "2"));

    // k1 is still served through the overlap, then forgotten.
    const auto path1 = "/SimpleNotificationService-" + k1.id() + ".pem";
    ring.prune(20'999);
    BOOST_TEST((ring.certificate_for_path(path1) == k1.certificate_pem()));
    ring.prune(21'000);
    BOOST_TEST(!ring.certificate_for_path(path1));
    BOOST_TEST((ring.certificate_for_path("/SimpleNotificationService-" + k2.id() + ".pem") ==
                k2.certificate_pem()));
    BOOST_TEST(!ring.certificate_for_path("/other.pem"));

    const auto route = sns::certificate_route(ring);
    sns::front_end_request req;
    req._method = "GET";
    req._path = "/SimpleNotificationService-" + k2.id() + ".pem";
    const auto r = route(req);
    BOOST_REQUIRE(r);
    BOOST_TEST(r->_body == k2.certificate_pem());
    req._path = "/";
    BOOST_TEST(!route(req));
}

BOOST_AUTO_TEST_CASE(confirmations_sign_their_own_members) {
    const auto k = sns::signing_key::generate("a", k_now_s);
    sns::signing_keyring ring({._cert_base_url = "https://h/"});
    ring.add(k, 0);
    sns::confirmation_fields f;
    f._message = "m";
    f._message_id = "id";
    f._subscribe_url = "https://h/?Action=ConfirmSubscription";
    f._token = "tok";
    f._topic_arn = "arn:aws:sns:us-east-1:111122223333:t";
    const auto s = ring.sign(sns::topic_record{}, f);
    BOOST_REQUIRE(s);
    BOOST_TEST(sns::string_to_sign(f) ==
               "Message\nm\nMessageId\nid\nSubscribeURL\nhttps://h/?Action=ConfirmSubscription\n"
               "Timestamp\n1970-01-01T00:00:00.000Z\nToken\ntok\nTopicArn\n"
               "arn:aws:sns:us-east-1:111122223333:t\nType\nSubscriptionConfirmation\n");
    BOOST_TEST(
        sns::verify_signature(k.certificate_pem(), sns::string_to_sign(f), s->_signature, "1"));
}
