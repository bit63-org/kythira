// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Gateways apart from front ends (`.kiro/specs/sns-compatible-notifications/`
// task 9, Requirements 10.1 and 10.5): the authenticated call's wire form,
// the front end's admit / handle_as split it rests on, and the gateway's
// forwarder (signatures refused at the gateway, unsigned GETs passed on
// whole, front ends taken in turn, a failed call answered as SNS's
// retryable InternalError and never sent twice).

#define BOOST_TEST_MODULE sns_gateway_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_gateway.hpp>

#include <raft/static_key_authorizer.hpp>

#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace sns = kythira::sns;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

namespace {

constexpr std::string_view k_secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
constexpr std::string_view k_account = "111122223333";
const auto k_now = sv4::detail::parse_amz_date("20261118T120000Z").value();

auto post(std::string body) -> sns::front_end_request {
    sns::front_end_request r;
    r._method = "POST";
    r._path = "/";
    r._body = std::move(body);
    r._source_ip = "192.0.2.10";
    r._secure = true;
    r._headers = {{"Host", "sns.us-east-1.amazonaws.com"},
                  {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"},
                  {"X-Amz-Date", "20261118T120000Z"}};
    return r;
}

// Signs `r` as `akid` (header form), as an SDK does.
auto sign(sns::front_end_request r, std::string_view akid) -> sns::front_end_request {
    sv4::service_rules rules;
    rules.service = "sns";
    rules.protocol = sv4::error_protocol::query;
    const sv4::credential_scope scope{"20261118", "us-east-1", "sns"};
    r._headers.emplace_back("Authorization", "AWS4-HMAC-SHA256 Credential=" + std::string(akid) +
                                                 "/" + scope.text() +
                                                 ", SignedHeaders=content-type;host;x-amz-date, "
                                                 "Signature=" +
                                                 std::string(64, '0'));
    const auto parsed =
        sv4::parse(sv4::request{r._method, r._path, r._query, r._headers, r._body}, rules, k_now);
    BOOST_REQUIRE_MESSAGE(parsed.has_value(), parsed.error().message);
    const auto sig = sv4::compute_signature(*parsed, sv4::derive_signing_key(k_secret, scope));
    r._headers.back().second.replace(r._headers.back().second.size() - 64, 64, sig);
    return r;
}

auto element(const std::string& xml, std::string_view tag) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open);
    const auto b = xml.find(close, a);
    if (a == std::string::npos || b == std::string::npos) {
        return {};
    }
    return xml.substr(a + open.size(), b - a - open.size());
}

auto echo(sns::call_context& ctx, const sns::params& in) -> sns::query_result<std::string> {
    kythira::aws_query::xml_writer w;
    w.element("Who", ctx._principal.arn);
    w.element("Message", in.get("Message").value_or(""));
    return w.str();
}

using front_end_t = sns::front_end<az::static_key_authorizer>;

/// A static-key authorizer with one admin key.
struct admin_auth : az::static_key_authorizer {
    admin_auth()
        : az::static_key_authorizer({{"AKIDADMIN", std::string(k_secret), std::string(k_account),
                                      "admin", az::static_role::admin}},
                                    "aws", [] { return k_now; }) {
        register_service(sns::sns_static_roles());
    }
};

/// A gateway's front end (authentication only) and a front end apart that
/// runs the API, joined by an in-process transport.
struct split {
    admin_auth gateway_auth;
    admin_auth back_auth;
    front_end_t gateway_fe{sns::front_end_config{}, gateway_auth};
    front_end_t back_fe{sns::front_end_config{}, back_auth};
    std::vector<std::string> called;  // the endpoint of each call
    std::vector<sns::authenticated_call> calls;
    bool down = false;
    std::optional<std::string> answer_override;

    split() {
        back_fe.on("Publish", echo);
        back_fe.on("ListTopics", echo);
    }

    auto transport() -> sns::peer_call {
        return [this](const std::string& url, std::string_view path,
                      const std::string& body) -> std::optional<sns::peer_answer> {
            called.push_back(url);
            BOOST_TEST(path == sns::k_call_path);
            if (down) {
                return std::nullopt;
            }
            if (answer_override) {
                return sns::peer_answer{._status = 200, ._body = *answer_override};
            }
            calls.push_back(sns::decode_call(body));
            return sns::peer_answer{
                ._status = 200,
                ._body = sns::encode_call_answer(sns::serve_call(back_fe, calls.back()))};
        };
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(wire)

BOOST_AUTO_TEST_CASE(a_call_and_its_answer_round_trip) {
    sns::authenticated_call c;
    c._request = post("Action=Publish&Message=hi");
    c._request._query = "x=1";
    az::principal_context p;
    p.type = az::principal_type::assumed_role;
    p.account = std::string(k_account);
    p.arn = "arn:aws:sts::111122223333:assumed-role/r/s";
    p.userid = "AROAEXAMPLE:s";
    p.access_key_id = "ASIAEXAMPLE";
    p.role_arn = "arn:aws:iam::111122223333:role/r";
    p.role_name = "r";
    p.session_name = "s";
    p.tags = {{"team", "blue"}, {"env", "prod"}};
    p.token_issue_time = std::chrono::system_clock::time_point(std::chrono::milliseconds(1'000));
    p.expires = std::chrono::system_clock::time_point(std::chrono::milliseconds(9'000));
    p.source_identity = "alice";
    p.session_policies = {R"({"Version":"2012-10-17"})"};
    p.transitive_tag_keys = {"team"};
    p.session_token = true;
    c._principal = p;

    const auto back = sns::decode_call(sns::encode_call(c));
    BOOST_TEST(back._request._method == "POST");
    BOOST_TEST(back._request._query == "x=1");
    BOOST_TEST(back._request._body == c._request._body);
    BOOST_TEST(back._request._source_ip == "192.0.2.10");
    BOOST_TEST(back._request._secure);
    BOOST_TEST((back._request._headers == c._request._headers));
    BOOST_TEST_REQUIRE(back._principal.has_value());
    const auto& q = *back._principal;
    BOOST_TEST((q.type == az::principal_type::assumed_role));
    BOOST_TEST(q.arn == p.arn);
    BOOST_TEST(q.role_name == "r");
    BOOST_TEST((q.tags == p.tags));
    BOOST_TEST((q.token_issue_time == p.token_issue_time));
    BOOST_TEST((q.expires == p.expires));
    BOOST_TEST(q.source_identity == "alice");
    BOOST_TEST((q.session_policies == p.session_policies));
    BOOST_TEST((q.transitive_tag_keys == p.transitive_tag_keys));
    BOOST_TEST(q.session_token);

    c._principal.reset();
    BOOST_TEST(!sns::decode_call(sns::encode_call(c))._principal.has_value());

    sns::front_end_response a;
    a._status = 404;
    a._headers = {{"Content-Type", "text/xml"}};
    a._body = "<ErrorResponse/>";
    const auto ab = sns::decode_call_answer(sns::encode_call_answer(a));
    BOOST_TEST(ab._status == 404U);
    BOOST_TEST((ab._headers == a._headers));
    BOOST_TEST(ab._body == a._body);
}

BOOST_AUTO_TEST_CASE(anything_but_one_whole_call_is_refused) {
    sns::authenticated_call c;
    c._request = post("Action=Publish");
    az::principal_context p;
    p.account = std::string(k_account);
    c._principal = p;
    const auto good = sns::encode_call(c);
    BOOST_CHECK_THROW((void)sns::decode_call(good.substr(0, good.size() - 1)),
                      sns::sns_codec_error);
    BOOST_CHECK_THROW((void)sns::decode_call(good + "x"), sns::sns_codec_error);
    BOOST_CHECK_THROW((void)sns::decode_call(""), sns::sns_codec_error);

    c._principal->account.clear();
    BOOST_CHECK_THROW((void)sns::decode_call(sns::encode_call(c)), sns::sns_codec_error);
    c._principal.reset();
    c._request._method.clear();
    BOOST_CHECK_THROW((void)sns::decode_call(sns::encode_call(c)), sns::sns_codec_error);

    sns::front_end_response a;
    a._status = 99;
    BOOST_CHECK_THROW((void)sns::decode_call_answer(sns::encode_call_answer(a)),
                      sns::sns_codec_error);
    a._status = 200;
    BOOST_CHECK_THROW((void)sns::decode_call_answer(sns::encode_call_answer(a) + "x"),
                      sns::sns_codec_error);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(front_end_split)

BOOST_FIXTURE_TEST_CASE(admit_then_handle_as_answers_as_handle_does, split) {
    const auto req = sign(post("Action=Publish&Message=hi&TopicArn=arn:aws:sns:us-east-1:"
                               "111122223333:t"),
                          "AKIDADMIN");
    auto a = back_fe.admit(req);
    BOOST_TEST_REQUIRE(std::holds_alternative<az::principal_context>(a));
    const auto& who = std::get<az::principal_context>(a);
    BOOST_TEST(who.access_key_id == "AKIDADMIN");
    const auto split_answer = back_fe.handle_as(req, who);
    const auto whole = back_fe.handle(req);
    BOOST_TEST(split_answer._status == 200U);
    BOOST_TEST(element(split_answer._body, "Who") == element(whole._body, "Who"));
    BOOST_TEST(element(split_answer._body, "Message") == "hi");

    // A bad signature is answered at admission, in the client's words.
    auto forged = req;
    forged._body += "&x=1";
    a = back_fe.admit(forged);
    BOOST_TEST_REQUIRE(std::holds_alternative<sns::front_end_response>(a));
    BOOST_TEST(std::get<sns::front_end_response>(a)._status == 403U);

    // handle_as still checks the request's shape and size.
    auto bad = req;
    bad._method = "PUT";
    BOOST_TEST(back_fe.handle_as(bad, who)._status == 400U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(forwarder)

BOOST_FIXTURE_TEST_CASE(signed_requests_reach_a_front_end_as_their_principal, split) {
    sns::gateway_forwarder g({"https://f1:9911", "https://f2:9911"}, transport());
    const auto req = sign(post("Action=Publish&Message=hi&TopicArn=arn:aws:sns:us-east-1:"
                               "111122223333:t"),
                          "AKIDADMIN");
    auto r = g.serve(gateway_fe, req);
    BOOST_TEST(r._status == 200U);
    BOOST_TEST(element(r._body, "Message") == "hi");
    BOOST_TEST(element(r._body, "Who").find("admin") != std::string::npos);
    BOOST_TEST_REQUIRE(calls.size() == 1U);
    BOOST_TEST_REQUIRE(calls[0]._principal.has_value());
    BOOST_TEST(calls[0]._request._source_ip == "192.0.2.10");
    BOOST_TEST(calls[0]._request._secure);

    // Front ends in turn.
    r = g.serve(gateway_fe, req);
    BOOST_TEST(r._status == 200U);
    BOOST_TEST((called == std::vector<std::string>{"https://f1:9911", "https://f2:9911"}));
    BOOST_TEST(g.calls() == 2U);
    BOOST_TEST(g.failures() == 0U);
}

BOOST_FIXTURE_TEST_CASE(a_bad_signature_is_refused_at_the_gateway, split) {
    sns::gateway_forwarder g({"https://f1:9911"}, transport());
    auto req = sign(post("Action=ListTopics"), "AKIDADMIN");
    req._body += "&NextToken=x";
    const auto r = g.serve(gateway_fe, req);
    BOOST_TEST(r._status == 403U);
    BOOST_TEST(called.empty());

    // So is an unsigned POST.
    BOOST_TEST(g.serve(gateway_fe, post("Action=ListTopics"))._status >= 400U);
    BOOST_TEST(called.empty());
}

BOOST_FIXTURE_TEST_CASE(an_unsigned_get_goes_on_whole, split) {
    sns::gateway_forwarder g({"https://f1:9911"}, transport());
    back_fe.set_public_route(
        [](const sns::front_end_request& q) -> std::optional<sns::front_end_response> {
            if (q._path != "/cert.pem") {
                return std::nullopt;
            }
            sns::front_end_response out;
            out._status = 200;
            out._body = "PEM";
            return out;
        });
    sns::front_end_request get;
    get._method = "GET";
    get._path = "/cert.pem";
    const auto r = g.serve(gateway_fe, get);
    BOOST_TEST(r._status == 200U);
    BOOST_TEST(r._body == "PEM");
    BOOST_TEST_REQUIRE(calls.size() == 1U);
    BOOST_TEST(!calls[0]._principal.has_value());

    BOOST_TEST(sns::gateway_forwarder::unsigned_get(get));
    get._query = "Action=ListTopics&X-Amz-Signature=abc";
    BOOST_TEST(!sns::gateway_forwarder::unsigned_get(get));
    get._query.clear();
    get._headers = {{"authorization", "AWS4-HMAC-SHA256 x"}};
    BOOST_TEST(!sns::gateway_forwarder::unsigned_get(get));
    BOOST_TEST(!sns::gateway_forwarder::unsigned_get(post("")));
}

BOOST_FIXTURE_TEST_CASE(a_failed_call_is_a_retryable_internal_error_sent_once, split) {
    sns::gateway_forwarder g({"https://f1:9911", "https://f2:9911"}, transport());
    const auto req = sign(post("Action=ListTopics"), "AKIDADMIN");
    down = true;
    auto r = g.serve(gateway_fe, req);
    BOOST_TEST(r._status == 500U);
    BOOST_TEST(element(r._body, "Code") == "InternalError");
    BOOST_TEST(called.size() == 1U);  // not retried on f2: it may have run
    BOOST_TEST(g.failures() == 1U);

    // A garbled answer is a failure too; the next request starts at f2.
    down = false;
    answer_override = "garbage";
    r = g.serve(gateway_fe, req);
    BOOST_TEST(r._status == 500U);
    BOOST_TEST((called == std::vector<std::string>{"https://f1:9911", "https://f2:9911"}));
    BOOST_TEST(g.failures() == 2U);
}

BOOST_AUTO_TEST_CASE(a_forwarder_needs_a_front_end_and_a_transport) {
    const sns::peer_call none;
    BOOST_CHECK_THROW(sns::gateway_forwarder(
                          {}, [](const std::string&, std::string_view,
                                 const std::string&) { return std::optional<sns::peer_answer>{}; }),
                      std::invalid_argument);
    BOOST_CHECK_THROW(sns::gateway_forwarder({"https://f1:9911"}, none), std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()
