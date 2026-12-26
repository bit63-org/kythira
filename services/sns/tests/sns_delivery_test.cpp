// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// SNS delivery workers (`.kiro/specs/sns-compatible-notifications/` task 6,
// Requirements 6.1 and 6.3-6.7), end to end: topics, subscriptions and
// messages go in through the front end and the service onto a local topic
// store with a real publish log, and a `delivery_worker` with recording
// targets takes them out. Covered: the SQS envelope and raw delivery,
// filter policies, HTTP headers and retries on SNS's default policy, the
// dead-letter queue for exhausted and refused deliveries, FIFO order per
// group with a slow group not holding back the rest, pending
// subscriptions, throttling, lease fencing between two workers and a
// drain, email with no relay, confirmation messages, and a delivery node in
// the delivery layer's member list (announce, backlog, latency, drain).

#define BOOST_TEST_MODULE sns_delivery_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_delivery_membership.hpp>
#include <kythira/sns/sns_signing.hpp>

#include <raft/record_segment_store.hpp>

#include <boost/json.hpp>

#include <unistd.h>

#include <cstdint>
#include <deque>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace sns = kythira::sns;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;
namespace q = kythira::aws_query;

namespace {

constexpr std::string_view k_account = "111122223333";
const std::string k_queue = "arn:aws:sqs:us-east-1:111122223333:inbox";
const std::string k_fifo_queue = "arn:aws:sqs:us-east-1:111122223333:inbox.fifo";
const std::string k_dlq = "arn:aws:sqs:us-east-1:111122223333:dead";

struct allow_all {
    az::principal_context who;
    allow_all() {
        who.account = std::string(k_account);
        who.arn = "arn:aws:iam::" + std::string(k_account) + ":user/alice";
        who.access_key_id = "AKIDALICE";
    }
    auto authenticate(const sv4::request&, const sv4::service_rules&) -> az::authn_result {
        return who;
    }
    auto authorize(const az::principal_context&, const az::authz_request&) -> az::authz_decision {
        az::authz_decision d;
        d.allowed = true;
        return d;
    }
};

struct temp_dir {
    std::filesystem::path _path;
    temp_dir() {
        static int n = 0;
        _path = std::filesystem::temp_directory_path() /
                ("sns_delivery_test_" + std::to_string(::getpid()) + "_" + std::to_string(++n));
        std::filesystem::remove_all(_path);
        std::filesystem::create_directories(_path);
    }
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(_path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
};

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

/// Records every request, and answers from a script (then delivered).
struct recorder {
    std::vector<sns::delivery_request> _seen;
    std::deque<sns::delivery_result> _script;

    auto answer(sns::delivery_request r) -> sns::delivery_result {
        _seen.push_back(std::move(r));
        if (_script.empty()) {
            return sns::delivery_result::ok();
        }
        auto res = _script.front();
        _script.pop_front();
        return res;
    }

    [[nodiscard]] auto sqs(std::size_t i) const -> const sns::sqs_delivery& {
        return std::get<sns::sqs_delivery>(_seen.at(i));
    }
    [[nodiscard]] auto http(std::size_t i) const -> const sns::http_delivery& {
        return std::get<sns::http_delivery>(_seen.at(i));
    }
};

struct fixture {
    temp_dir dir;
    std::unique_ptr<kythira::record_segment_store> segments = [this] {
        kythira::record_segment_store_options o;
        o._data_dir = dir._path;
        o._barriers_enabled = false;
        // Small segments, so the archive tests seal and trim a few.
        o._max_segment_bytes = 4096;
        return std::make_unique<kythira::record_segment_store>(o);
    }();
    sns::local_topic_store<> store{segments.get()};
    sns::local_delivery_state<> state{store};
    std::int64_t now = 1'763'467'200'000;

    /// A key provider that counts its calls and can be made to fail.
    struct test_provider {
        std::shared_ptr<int> _generated = std::make_shared<int>(0);
        std::shared_ptr<int> _decrypted = std::make_shared<int>(0);
        std::shared_ptr<bool> _down = std::make_shared<bool>(false);
        kythira::kms_provider::local_kms_provider _inner{"test passphrase"};
        auto generate_data_key(const std::string& id,
                               const kythira::kms_provider::encryption_context& c)
            -> kythira::kms_provider::generated_data_key {
            ++*_generated;
            return _inner.generate_data_key(id, c);
        }
        auto decrypt_data_key(const std::string& id, const std::string& wrapped,
                              const kythira::kms_provider::encryption_context& c)
            -> kythira::kms_provider::data_key_bytes {
            ++*_decrypted;
            if (*_down) {
                throw kythira::kms_provider::kms_error(
                    kythira::kms_provider::kms_failure::unavailable, "down");
            }
            return _inner.decrypt_data_key(id, wrapped, c);
        }
    };
    test_provider provider;
    sns::sns_sse sse{[this] {
        sns::sse_config c;
        c._provider = kythira::kms_provider::key_provider(provider);
        c._now_ms = [this] { return now; };
        return c;
    }()};

    allow_all auth;
    sns::front_end<allow_all> fe{sns::front_end_config{}, auth};
    std::vector<std::pair<sns::topic_record, sns::subscription_record>> confirmations;
    sns::sns_service service{store, [this] {
                                 sns::service_config c;
                                 c._now_ms = [this] { return now; };
                                 c._on_confirmation_needed = [this](const auto& t, const auto& s) {
                                     confirmations.emplace_back(t, s);
                                 };
                                 c._sse = &sse;
                                 return c;
                             }()};

    recorder rec;
    sns::delivery_targets targets = [this] {
        sns::delivery_targets t;
        t._kythira_sqs = [this](const sns::sqs_delivery& d) { return rec.answer(d); };
        t._http = [this](const sns::http_delivery& d) { return rec.answer(d); };
        return t;
    }();

    fixture() { service.attach(fe); }

    auto config(std::string owner = "node-1") -> sns::delivery_config {
        sns::delivery_config c;
        c._owner = std::move(owner);
        c._now_ms = [this] { return now; };
        return c;
    }

    auto call(std::string_view action,
              const std::vector<std::pair<std::string, std::string>>& params = {})
        -> sns::front_end_response {
        std::string body = "Action=" + std::string(action) + "&Version=2010-03-31";
        for (const auto& [k, v] : params) {
            body += "&" + q::url_encode(k) + "=" + q::url_encode(v);
        }
        sns::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = std::move(body);
        r._headers = {{"Host", "sns.us-east-1.amazonaws.com"},
                      {"Content-Type", "application/x-www-form-urlencoded"}};
        return fe.handle(r);
    }

    auto create(std::string_view name, std::vector<std::pair<std::string, std::string>> extra = {})
        -> std::string {
        extra.insert(extra.begin(), {"Name", std::string(name)});
        const auto r = call("CreateTopic", extra);
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
        return element(r._body, "TopicArn");
    }

    auto subscribe(const std::string& arn, std::string protocol, std::string endpoint,
                   const std::vector<std::pair<std::string, std::string>>& attrs = {})
        -> std::string {
        std::vector<std::pair<std::string, std::string>> p{{"TopicArn", arn},
                                                           {"Protocol", std::move(protocol)},
                                                           {"Endpoint", std::move(endpoint)}};
        int i = 0;
        for (const auto& [k, v] : attrs) {
            ++i;
            p.emplace_back("Attributes.entry." + std::to_string(i) + ".key", k);
            p.emplace_back("Attributes.entry." + std::to_string(i) + ".value", v);
        }
        const auto r = call("Subscribe", p);
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
        return element(r._body, "SubscriptionArn");
    }

    auto publish(const std::string& arn, std::string message,
                 std::vector<std::pair<std::string, std::string>> extra = {}) -> std::string {
        extra.insert(extra.begin(), {{"TopicArn", arn}, {"Message", std::move(message)}});
        const auto r = call("Publish", extra);
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
        return element(r._body, "MessageId");
    }

    auto fifo_publish(const std::string& arn, std::string message, std::string group)
        -> std::string {
        const auto dedup = message;
        return publish(arn, std::move(message),
                       {{"MessageGroupId", std::move(group)}, {"MessageDeduplicationId", dedup}});
    }

    auto only_subscription(std::string_view topic) -> sns::subscription_record {
        const auto subs = store.subscriptions_of(store.find_topic(k_account, topic)->_id);
        BOOST_REQUIRE_EQUAL(subs.size(), 1U);
        return subs.front();
    }
};

auto json(const std::string& body) -> boost::json::object {
    return boost::json::parse(body).as_object();
}

auto header(const sns::header_list& h, std::string_view name) -> std::string {
    for (const auto& [k, v] : h) {
        if (k == name) {
            return v;
        }
    }
    return "<absent>";
}

}  // namespace

BOOST_AUTO_TEST_SUITE(sqs_targets)

BOOST_FIXTURE_TEST_CASE(wraps_each_message_in_the_sns_envelope_once, fixture) {
    const auto arn = create("orders");
    subscribe(arn, "sqs", k_queue);
    const auto id = publish(arn, "hello", {{"Subject", "greeting"}});
    publish(arn, "again");

    sns::delivery_worker w{state, targets, config()};
    const auto stats = w.run_once();
    BOOST_TEST(stats._delivered == 2U);
    BOOST_TEST(stats._commits == 1U);
    BOOST_REQUIRE_EQUAL(rec._seen.size(), 2U);
    const auto& d = rec.sqs(0);
    BOOST_TEST(d._queue_arn == k_queue);
    BOOST_TEST(d._attributes.empty());
    const auto doc = json(d._body);
    BOOST_TEST(doc.at("Type").as_string() == "Notification");
    BOOST_TEST(doc.at("MessageId").as_string() == id);
    BOOST_TEST(doc.at("TopicArn").as_string() == arn);
    BOOST_TEST(doc.at("Subject").as_string() == "greeting");
    BOOST_TEST(doc.at("Message").as_string() == "hello");
    BOOST_TEST(std::string(doc.at("UnsubscribeURL").as_string())
                   .starts_with("https://sns.us-east-1.amazonaws.com/"
                                "?Action=Unsubscribe&SubscriptionArn=" +
                                arn + ":"));
    BOOST_TEST(!doc.contains("SequenceNumber"));
    BOOST_TEST(json(rec.sqs(1)._body).at("Message").as_string() == "again");

    // Committed: a second pass, or a new worker, delivers nothing again.
    BOOST_TEST(w.run_once()._delivered == 0U);
    const auto sub = only_subscription("orders");
    BOOST_TEST(store.machine().cursor(sub._id, 0) == 2U);
    BOOST_TEST(rec._seen.size() == 2U);
}

BOOST_FIXTURE_TEST_CASE(raw_delivery_sends_the_message_and_its_attributes, fixture) {
    const auto arn = create("orders");
    subscribe(arn, "sqs", k_queue, {{"RawMessageDelivery", "true"}});
    publish(arn, "plain body",
            {{"MessageAttributes.entry.1.Name", "color"},
             {"MessageAttributes.entry.1.Value.DataType", "String"},
             {"MessageAttributes.entry.1.Value.StringValue", "red"}});
    sns::delivery_worker w{state, targets, config()};
    BOOST_TEST(w.run_once()._delivered == 1U);
    const auto& d = rec.sqs(0);
    BOOST_TEST(d._body == "plain body");
    BOOST_REQUIRE(d._attributes.contains("color"));
    BOOST_TEST(*d._attributes.at("color")._string_value == "red");
}

BOOST_FIXTURE_TEST_CASE(filter_policies_skip_messages_and_move_the_cursor, fixture) {
    const auto arn = create("orders");
    subscribe(arn, "sqs", k_queue, {{"FilterPolicy", R"({"color":["red"]})"}});
    const auto attr = [](std::string v) {
        return std::vector<std::pair<std::string, std::string>>{
            {"MessageAttributes.entry.1.Name", "color"},
            {"MessageAttributes.entry.1.Value.DataType", "String"},
            {"MessageAttributes.entry.1.Value.StringValue", std::move(v)}};
    };
    publish(arn, "blue one", attr("blue"));
    publish(arn, "red one", attr("red"));
    publish(arn, "no attributes");
    sns::delivery_worker w{state, targets, config()};
    const auto stats = w.run_once();
    BOOST_TEST(stats._delivered == 1U);
    BOOST_TEST(stats._filtered == 2U);
    BOOST_TEST(json(rec.sqs(0)._body).at("Message").as_string() == "red one");
    BOOST_TEST(store.machine().cursor(only_subscription("orders")._id, 0) == 3U);
}

BOOST_FIXTURE_TEST_CASE(real_sqs_accounts_go_to_the_aws_target, fixture) {
    const auto arn = create("orders");
    const std::string aws_queue = "arn:aws:sqs:us-east-1:999988887777:remote";
    // Another account's queue waits for a token; confirm it through the
    // message the confirmation hook was handed.
    subscribe(arn, "sqs", aws_queue);
    BOOST_REQUIRE_EQUAL(confirmations.size(), 1U);
    std::vector<sns::sqs_delivery> aws;
    targets._aws_sqs = [&aws](const sns::sqs_delivery& d) {
        aws.push_back(d);
        return sns::delivery_result::ok();
    };
    targets._aws_sqs_accounts = {"999988887777"};
    const auto& [t, s] = confirmations.front();
    BOOST_TEST((sns::send_confirmation(targets, config(), t, s)._outcome ==
                sns::delivery_outcome::delivered));
    BOOST_REQUIRE_EQUAL(aws.size(), 1U);
    const auto doc = json(aws.front()._body);
    BOOST_TEST(doc.at("Type").as_string() == "SubscriptionConfirmation");
    BOOST_TEST(doc.at("Token").as_string() == s._token);
    BOOST_TEST(aws.front()._group_id.empty());
    BOOST_TEST(call("ConfirmSubscription",
                    {{"TopicArn", arn}, {"Token", std::string(doc.at("Token").as_string())}})
                   ._status == 200U);

    publish(arn, "to aws");
    sns::delivery_worker w{state, targets, config()};
    BOOST_TEST(w.run_once()._delivered == 1U);
    BOOST_TEST(aws.size() == 2U);
    BOOST_TEST(rec._seen.empty());
}

BOOST_FIXTURE_TEST_CASE(another_accounts_fifo_queue_gets_a_grouped_confirmation, fixture) {
    // Real SQS refuses a FIFO send without MessageGroupId, which lost the
    // first real-cloud run's FIFO confirmations.
    const auto arn = create("orders.fifo", {{"Attributes.entry.1.key", "FifoTopic"},
                                            {"Attributes.entry.1.value", "true"}});
    subscribe(arn, "sqs", "arn:aws:sqs:us-east-1:999988887777:remote.fifo");
    BOOST_REQUIRE_EQUAL(confirmations.size(), 1U);
    std::vector<sns::sqs_delivery> aws;
    targets._aws_sqs = [&aws](const sns::sqs_delivery& d) {
        aws.push_back(d);
        return sns::delivery_result::ok();
    };
    targets._aws_sqs_accounts = {"999988887777"};
    const auto& [t, s] = confirmations.front();
    BOOST_TEST((sns::send_confirmation(targets, config(), t, s)._outcome ==
                sns::delivery_outcome::delivered));
    BOOST_REQUIRE_EQUAL(aws.size(), 1U);
    const auto doc = json(aws.front()._body);
    BOOST_TEST(doc.at("Type").as_string() == "SubscriptionConfirmation");
    BOOST_TEST(aws.front()._group_id == std::string(doc.at("MessageId").as_string()));
    BOOST_TEST(aws.front()._dedup_id == aws.front()._group_id);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(http_targets)

BOOST_FIXTURE_TEST_CASE(confirmation_goes_out_with_sns_headers_and_links, fixture) {
    const auto arn = create("orders");
    BOOST_TEST(subscribe(arn, "https", "https://example.com/hook") == "pending confirmation");
    BOOST_REQUIRE_EQUAL(confirmations.size(), 1U);
    const auto& [t, s] = confirmations.front();
    BOOST_TEST((sns::send_confirmation(targets, config(), t, s)._outcome ==
                sns::delivery_outcome::delivered));
    const auto& h = rec.http(0);
    BOOST_TEST(h._url == "https://example.com/hook");
    BOOST_TEST(header(h._headers, "x-amz-sns-message-type") == "SubscriptionConfirmation");
    BOOST_TEST(header(h._headers, "x-amz-sns-subscription-arn") == "<absent>");
    BOOST_TEST(header(h._headers, "x-amz-sns-topic-arn") == arn);
    const auto doc = json(h._body);
    BOOST_TEST(doc.at("SubscribeURL").as_string() ==
               "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn=" + arn +
                   "&Token=" + s._token);

    // Subscribing again while pending hands out a new token and a new
    // confirmation.
    subscribe(arn, "https", "https://example.com/hook");
    BOOST_TEST(confirmations.size() == 2U);
    BOOST_TEST(confirmations.back().second._token != s._token);
}

BOOST_FIXTURE_TEST_CASE(pending_subscriptions_get_only_what_follows_confirmation, fixture) {
    const auto arn = create("orders");
    subscribe(arn, "https", "https://example.com/hook");
    publish(arn, "before");
    sns::delivery_worker w{state, targets, config()};
    BOOST_TEST(w.run_once()._delivered == 0U);
    BOOST_TEST(rec._seen.empty());

    const auto token = confirmations.back().second._token;
    BOOST_REQUIRE(call("ConfirmSubscription", {{"TopicArn", arn}, {"Token", token}})._status ==
                  200U);
    publish(arn, "after");
    BOOST_TEST(w.run_once()._delivered == 1U);
    const auto& h = rec.http(0);
    BOOST_TEST(json(h._body).at("Message").as_string() == "after");
    BOOST_TEST(header(h._headers, "x-amz-sns-message-type") == "Notification");
    BOOST_TEST(header(h._headers, "user-agent") == "Amazon Simple Notification Service Agent");
    BOOST_TEST(header(h._headers, "x-amz-sns-subscription-arn").starts_with(arn + ":"));
}

/// An https subscription, confirmed.
auto confirmed_https(fixture& f, const std::string& arn,
                     const std::vector<std::pair<std::string, std::string>>& attrs = {}) -> void {
    f.subscribe(arn, "https", "https://example.com/hook", attrs);
    const auto token = f.confirmations.back().second._token;
    BOOST_REQUIRE(f.call("ConfirmSubscription", {{"TopicArn", arn}, {"Token", token}})._status ==
                  200U);
}

BOOST_FIXTURE_TEST_CASE(failures_retry_on_the_default_policy_then_go_to_the_dlq, fixture) {
    const auto arn = create("orders");
    confirmed_https(*this, arn, {{"RedrivePolicy", R"({"deadLetterTargetArn":")" + k_dlq + "\"}"}});
    publish(arn, "flaky");
    // SNS's default: three retries 20 seconds apart, four attempts in all.
    for (int i = 0; i < 4; ++i) {
        rec._script.push_back(sns::http_status_result(503));
    }
    sns::delivery_worker w{state, targets, config()};
    auto stats = w.run_once();
    BOOST_TEST(stats._retried == 1U);
    const auto sub = only_subscription("orders");
    // The cursor moves past it; the retry state holds it.
    BOOST_TEST(store.machine().cursor(sub._id, 0) == 1U);
    auto retries = store.machine().retries_of(sub._id, 0);
    BOOST_REQUIRE_EQUAL(retries.size(), 1U);
    BOOST_TEST(retries[0].second._attempt == 1U);
    BOOST_TEST(retries[0].second._next_ms == now + 20'000);

    // Not due yet: nothing is tried.
    now += 19'999;
    BOOST_TEST(w.run_once()._retried == 0U);
    BOOST_TEST(rec._seen.size() == 1U);

    for (int i = 0; i < 3; ++i) {
        now += 20'000;
        stats = w.run_once();
    }
    BOOST_TEST(rec._seen.size() == 5U);  // four attempts, then the dead-letter send
    BOOST_TEST(stats._dead_lettered == 1U);
    BOOST_TEST(store.machine().retries_of(sub._id, 0).empty());
    const auto& dead = rec.sqs(4);
    BOOST_TEST(dead._queue_arn == k_dlq);
    BOOST_TEST(json(dead._body).at("Message").as_string() == "flaky");
    BOOST_TEST(*dead._attributes.at("ErrorCode")._string_value == "HttpStatus503");
}

BOOST_FIXTURE_TEST_CASE(refused_deliveries_skip_the_retries, fixture) {
    const auto arn = create("orders");
    confirmed_https(*this, arn, {{"RedrivePolicy", R"({"deadLetterTargetArn":")" + k_dlq + "\"}"}});
    publish(arn, "gone");
    rec._script.push_back(sns::http_status_result(404));
    sns::delivery_worker w{state, targets, config()};
    const auto stats = w.run_once();
    BOOST_TEST(stats._retried == 0U);
    BOOST_TEST(stats._dead_lettered == 1U);
    BOOST_TEST(rec.sqs(1)._queue_arn == k_dlq);
    BOOST_TEST(*rec.sqs(1)._attributes.at("ErrorCode")._string_value == "HttpStatus404");
}

BOOST_FIXTURE_TEST_CASE(a_failing_dlq_is_tried_again_and_no_dlq_drops, fixture) {
    const auto arn = create("orders");
    confirmed_https(*this, arn, {{"RedrivePolicy", R"({"deadLetterTargetArn":")" + k_dlq + "\"}"}});
    publish(arn, "gone");
    rec._script = {sns::http_status_result(404), sns::delivery_result::retry("QueueBusy")};
    sns::delivery_worker w{state, targets, config()};
    auto stats = w.run_once();
    BOOST_TEST(stats._dead_lettered == 0U);
    const auto sub = only_subscription("orders");
    BOOST_REQUIRE_EQUAL(store.machine().retries_of(sub._id, 0).size(), 1U);
    now += 20'000;
    stats = w.run_once();
    BOOST_TEST(stats._dead_lettered == 1U);
    // Only the dead-letter send was tried again, not the endpoint.
    BOOST_TEST(rec._seen.size() == 3U);
    BOOST_TEST(rec.sqs(2)._queue_arn == k_dlq);
    BOOST_TEST(store.machine().retries_of(sub._id, 0).empty());

    // Without a RedrivePolicy the message is dropped.
    const auto plain = create("plain");
    confirmed_https(*this, plain);
    publish(plain, "also gone");
    rec._script = {sns::http_status_result(410)};
    stats = w.run_once();
    BOOST_TEST(stats._dropped == 1U);
    BOOST_TEST(rec._seen.size() == 4U);
}

BOOST_FIXTURE_TEST_CASE(subscription_delivery_policy_and_throttle_apply, fixture) {
    const auto arn = create("orders");
    confirmed_https(
        *this, arn,
        {{"DeliveryPolicy",
          R"({"healthyRetryPolicy":{"numRetries":1,"minDelayTarget":5,"maxDelayTarget":5},)"
          R"("throttlePolicy":{"maxReceivesPerSecond":1},)"
          R"("requestPolicy":{"headerContentType":"application/json"}})"}});
    publish(arn, "one");
    publish(arn, "two");
    sns::delivery_worker w{state, targets, config()};
    auto stats = w.run_once();
    BOOST_TEST(stats._delivered == 1U);
    BOOST_TEST(stats._throttled == 1U);
    BOOST_TEST(header(rec.http(0)._headers, "content-type") == "application/json");
    const auto sub = only_subscription("orders");
    BOOST_TEST(store.machine().cursor(sub._id, 0) == 1U);

    now += 1000;
    rec._script = {sns::http_status_result(500)};
    stats = w.run_once();
    BOOST_TEST(stats._retried == 1U);
    BOOST_TEST(store.machine().retries_of(sub._id, 0).at(0).second._next_ms == now + 5000);
    now += 5000;
    rec._script = {sns::http_status_result(500)};
    stats = w.run_once();
    // One retry only, and no dead-letter queue: dropped.
    BOOST_TEST(stats._dropped == 1U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(fifo)

BOOST_FIXTURE_TEST_CASE(a_failing_group_waits_without_holding_back_others, fixture) {
    const auto arn = create("orders.fifo", {{"Attributes.entry.1.key", "FifoTopic"},
                                            {"Attributes.entry.1.value", "true"}});
    subscribe(arn, "sqs", k_fifo_queue);
    fifo_publish(arn, "a1", "A");
    fifo_publish(arn, "b1", "B");
    fifo_publish(arn, "a2", "A");
    fifo_publish(arn, "b2", "B");
    rec._script = {sns::delivery_result::retry("QueueBusy")};  // a1 fails once

    sns::delivery_worker w{state, targets, config()};
    auto stats = w.run_once();
    BOOST_TEST(stats._retried == 1U);
    BOOST_TEST(stats._parked == 1U);  // a2 waits behind a1
    BOOST_TEST(stats._delivered == 2U);
    std::vector<std::string> order;
    for (std::size_t i = 0; i < rec._seen.size(); ++i) {
        order.emplace_back(json(rec.sqs(i)._body).at("Message").as_string());
    }
    BOOST_TEST(order == (std::vector<std::string>{"a1", "b1", "b2"}),
               boost::test_tools::per_element());
    const auto& b1 = rec.sqs(1);
    BOOST_TEST(b1._group_id == "B");
    BOOST_TEST(b1._dedup_id == "b1");
    BOOST_TEST(json(b1._body).at("SequenceNumber").as_string() == "00000000000000000002");

    // a1 is retried (the managed policy retries at once) and a2 follows it
    // in the same pass, in order.
    stats = w.run_once();
    BOOST_TEST(stats._delivered == 2U);
    BOOST_TEST(json(rec.sqs(3)._body).at("Message").as_string() == "a1");
    BOOST_TEST(json(rec.sqs(4)._body).at("Message").as_string() == "a2");
    BOOST_TEST(store.machine().retries_of(only_subscription("orders.fifo")._id, 0).empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(leases)

BOOST_FIXTURE_TEST_CASE(one_worker_per_partition_and_a_stale_one_is_fenced, fixture) {
    const auto arn = create("orders");
    subscribe(arn, "sqs", k_queue);
    sns::delivery_worker a{state, targets, config("node-a")};
    sns::delivery_worker b{state, targets, config("node-b")};
    BOOST_TEST(a.run_once()._leases_acquired == 1U);
    // b sees a's live lease on the replica and proposes nothing: an idle
    // cluster commits no refused acquire per worker per pass.
    const auto applied = store.machine().last_applied_index();
    BOOST_TEST(b.run_once()._leases_acquired == 0U);
    BOOST_TEST(b.run_once()._leases_acquired == 0U);
    BOOST_TEST(store.machine().last_applied_index() == applied);
    BOOST_TEST(b.held().empty());

    // a stalls past its lease; b takes over and delivers.
    now += 31'000;
    publish(arn, "m1");
    BOOST_TEST(b.run_once()._delivered == 1U);
    BOOST_TEST(b.held().size() == 1U);
    // a wakes: its renewal is refused and it stops without delivering.
    const auto stale = a.run_once();
    BOOST_TEST(stale._leases_lost == 1U);
    BOOST_TEST(stale._delivered == 0U);
    BOOST_TEST(rec._seen.size() == 1U);
}

/// The worker's view of the group, with commits that can go unanswered, as
/// they do while the group elects a leader or its leader is still applying.
class unanswered_commits final : public sns::delivery_state {
public:
    explicit unanswered_commits(sns::delivery_state& inner) : _inner(inner) {}
    bool _down = false;
    int _commits_tried = 0;

    auto submit(const sns::topic_command& c) -> std::optional<sns::apply_result> override {
        if (std::holds_alternative<sns::commit_delivery_command>(c)) {
            ++_commits_tried;
            if (_down) {
                return std::nullopt;
            }
        }
        return _inner.submit(c);
    }
    [[nodiscard]] auto topic_ids() const -> std::vector<std::uint64_t> override {
        return _inner.topic_ids();
    }
    [[nodiscard]] auto topic_by_id(std::uint64_t id) const
        -> std::optional<sns::topic_record> override {
        return _inner.topic_by_id(id);
    }
    [[nodiscard]] auto subscriptions_in(const sns::delivery_partition& p) const
        -> std::vector<sns::subscription_record> override {
        return _inner.subscriptions_in(p);
    }
    [[nodiscard]] auto cursor(std::uint64_t sub, std::uint32_t part) const
        -> std::uint64_t override {
        return _inner.cursor(sub, part);
    }
    [[nodiscard]] auto retries_of(std::uint64_t sub, std::uint32_t part) const
        -> std::vector<std::pair<std::uint64_t, sns::retry_record>> override {
        return _inner.retries_of(sub, part);
    }
    [[nodiscard]] auto last_seq(std::uint64_t topic, std::uint32_t part) const
        -> std::uint64_t override {
        return _inner.last_seq(topic, part);
    }
    [[nodiscard]] auto read(std::uint64_t topic, std::uint32_t part, std::uint64_t from,
                            std::size_t max) const
        -> std::vector<kythira::segment_record> override {
        return _inner.read(topic, part, from, max);
    }
    [[nodiscard]] auto replay(std::uint64_t sub, std::uint32_t part) const
        -> std::optional<sns::replay_record> override {
        return _inner.replay(sub, part);
    }
    [[nodiscard]] auto first_seq_at(std::uint64_t topic, std::uint32_t part, std::int64_t ts) const
        -> std::uint64_t override {
        return _inner.first_seq_at(topic, part, ts);
    }
    [[nodiscard]] auto lease_of(const sns::delivery_partition& p) const
        -> std::optional<sns::lease_record> override {
        return _inner.lease_of(p);
    }

private:
    sns::delivery_state& _inner;
};

BOOST_FIXTURE_TEST_CASE(an_unanswered_commit_is_held_not_delivered_again, fixture) {
    // While the group does not answer, the worker keeps what it delivered
    // and commits it before delivering anything more, rather than
    // delivering the same messages again on every pass.
    const auto arn = create("orders");
    subscribe(arn, "sqs", k_queue);
    unanswered_commits flaky(state);
    sns::delivery_worker w{flaky, targets, config("node-a")};
    publish(arn, "m1");
    flaky._down = true;
    BOOST_TEST(w.run_once()._delivered == 1U);
    publish(arn, "m2");
    for (int i = 0; i < 5; ++i) {
        const auto held = w.run_once();
        BOOST_TEST(held._delivered == 0U);
        BOOST_TEST(held._commits_held == 1U);
    }
    BOOST_TEST(rec._seen.size() == 1U);
    flaky._down = false;
    // The held commit goes in, then m2 goes out: each message once.
    const auto back = w.run_once();
    BOOST_TEST(back._commits == 2U);
    BOOST_TEST(back._delivered == 1U);
    BOOST_REQUIRE_EQUAL(rec._seen.size(), 2U);
    BOOST_TEST(json(rec.sqs(1)._body).at("Message").as_string() == "m2");

    // Unanswered, then released on a clean stop: the next owner delivers
    // nothing again.
    publish(arn, "m3");
    flaky._down = true;
    BOOST_TEST(w.run_once()._delivered == 1U);
    flaky._down = false;
    w.release_all();
    sns::delivery_worker b{state, targets, config("node-b")};
    BOOST_TEST(b.run_once()._delivered == 0U);
    BOOST_TEST(rec._seen.size() == 3U);
}

BOOST_FIXTURE_TEST_CASE(a_drain_hands_partitions_over_at_once, fixture) {
    const auto arn = create("orders", {});
    subscribe(arn, "sqs", k_queue);
    sns::delivery_worker a{state, targets, config("node-a")};
    sns::delivery_worker b{state, targets, config("node-b")};
    publish(arn, "m1");
    BOOST_TEST(a.run_once()._delivered == 1U);
    a.release_all();
    publish(arn, "m2");
    const auto stats = b.run_once();
    BOOST_TEST(stats._leases_acquired == 1U);
    // Nothing a committed is delivered again.
    BOOST_TEST(stats._delivered == 1U);
    BOOST_TEST(json(rec.sqs(1)._body).at("Message").as_string() == "m2");
}

BOOST_FIXTURE_TEST_CASE(owns_limits_the_partitions_a_worker_tries, fixture) {
    create("orders");
    auto cfg = config();
    cfg._owns = [](const sns::delivery_partition&) { return false; };
    sns::delivery_worker w{state, targets, cfg};
    BOOST_TEST(w.run_once()._leases_acquired == 0U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(email)

BOOST_FIXTURE_TEST_CASE(email_is_off_without_a_relay_and_text_with_one, fixture) {
    const auto arn = create("orders");
    subscribe(arn, "email", "ops@example.com");
    const auto token = confirmations.back().second._token;
    BOOST_REQUIRE(call("ConfirmSubscription", {{"TopicArn", arn}, {"Token", token}})._status ==
                  200U);
    publish(arn, "disk full", {{"Subject", "alert"}});
    sns::delivery_worker off{state, targets, config()};
    BOOST_TEST(off.run_once()._dropped == 1U);
    off.release_all();

    std::vector<sns::email_delivery> sent;
    targets._smtp = [&sent](const sns::email_delivery& e) {
        sent.push_back(e);
        return sns::delivery_result::ok();
    };
    publish(arn, "disk full again");
    sns::delivery_worker on{state, targets, config()};
    BOOST_TEST(on.run_once()._delivered == 1U);
    BOOST_REQUIRE_EQUAL(sent.size(), 1U);
    BOOST_TEST(sent[0]._to == "ops@example.com");
    BOOST_TEST(sent[0]._subject == "AWS Notification Message");
    BOOST_TEST(sent[0]._body.starts_with("disk full again\n\n--\n"));
    BOOST_TEST(sent[0]._body.find("?Action=Unsubscribe&SubscriptionArn=" + arn + ":") !=
               std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_CASE(http_status_classes) {
    BOOST_TEST((sns::http_status_result(204)._outcome == sns::delivery_outcome::delivered));
    BOOST_TEST((sns::http_status_result(0)._outcome == sns::delivery_outcome::retry));
    BOOST_TEST((sns::http_status_result(429)._outcome == sns::delivery_outcome::retry));
    BOOST_TEST((sns::http_status_result(502)._outcome == sns::delivery_outcome::retry));
    BOOST_TEST((sns::http_status_result(403)._outcome == sns::delivery_outcome::refused));
    BOOST_TEST((sns::http_status_result(301)._outcome == sns::delivery_outcome::refused));
}

BOOST_FIXTURE_TEST_CASE(deliveries_are_signed_and_the_certificate_is_served, fixture) {
    sns::signing_keyring ring({._cert_base_url = "https://sns.us-east-1.amazonaws.com/"});
    ring.add(sns::signing_key::generate("sns.us-east-1.amazonaws.com", now / 1000), now);
    fe.set_public_route(sns::certificate_route(ring));
    const auto arn = create("orders", {{"Attributes.entry.1.key", "SignatureVersion"},
                                       {"Attributes.entry.1.value", "2"}});
    subscribe(arn, "sqs", k_queue);
    publish(arn, "signed", {{"Subject", "s"}});
    auto cfg = config();
    sns::use_keyring(cfg, ring);
    sns::delivery_worker w{state, targets, cfg};
    BOOST_TEST(w.run_once()._delivered == 1U);
    const auto doc = json(rec.sqs(0)._body);
    BOOST_TEST(doc.at("SignatureVersion").as_string() == "2");

    // A validator fetches the certificate, unsigned, from the gateway.
    const std::string url(doc.at("SigningCertURL").as_string());
    const std::string base = "https://sns.us-east-1.amazonaws.com";
    BOOST_REQUIRE(url.starts_with(base));
    sns::front_end_request get;
    get._method = "GET";
    get._path = url.substr(base.size());
    const auto cert = fe.handle(get);
    BOOST_REQUIRE_EQUAL(cert._status, 200U);

    sns::notification_fields f;
    f._message = "signed";
    f._message_id = std::string(doc.at("MessageId").as_string());
    f._subject = "s";
    f._timestamp_ms = now;
    f._topic_arn = arn;
    BOOST_TEST(sns::verify_signature(cert._body, sns::string_to_sign(f),
                                     std::string(doc.at("Signature").as_string()), "2"));
}

BOOST_AUTO_TEST_SUITE(encryption)

BOOST_FIXTURE_TEST_CASE(sealed_in_the_log_and_opened_by_delivery, fixture) {
    const auto arn = create("secret", {{"Attributes.entry.1.key", "KmsMasterKeyId"},
                                       {"Attributes.entry.1.value", "alias/aws/sns"}});
    subscribe(arn, "sqs", k_queue, {{"FilterPolicy", R"({"color":["red"]})"}});
    const auto red = std::vector<std::pair<std::string, std::string>>{
        {"MessageAttributes.entry.1.Name", "color"},
        {"MessageAttributes.entry.1.Value.DataType", "String"},
        {"MessageAttributes.entry.1.Value.StringValue", "red"}};
    publish(arn, "top secret text", red);
    publish(arn, "second secret", red);
    // One data key for both, within the reuse period.
    BOOST_TEST(*provider._generated == 1);

    // The log holds ciphertext only.
    const auto topic_id = store.find_topic(k_account, "secret")->_id;
    for (const auto& r : state.read(topic_id, 0, 1, 10)) {
        const auto sm = sns::decode_stored_message(r._data);
        BOOST_TEST(sns::is_sealed_payload(sm._payload));
        const std::string bytes(reinterpret_cast<const char*>(sm._payload.data()),
                                sm._payload.size());
        BOOST_TEST(bytes.find("secret") == std::string::npos);
        BOOST_TEST(bytes.find("red") == std::string::npos);
    }

    // A worker without SSE leaves them for one that has it.
    sns::delivery_worker blind{state, targets, config("blind")};
    auto stats = blind.run_once();
    BOOST_TEST(stats._unavailable == 1U);
    BOOST_TEST(stats._dropped == 0U);
    blind.release_all();

    auto cfg = config();
    sns::use_sse(cfg, sse);
    sns::delivery_worker w{state, targets, cfg};
    *provider._down = true;
    stats = w.run_once();
    BOOST_TEST(stats._unavailable == 1U);
    BOOST_TEST(rec._seen.empty());
    *provider._down = false;
    stats = w.run_once();
    BOOST_TEST(stats._delivered == 2U);
    BOOST_TEST(json(rec.sqs(0)._body).at("Message").as_string() == "top secret text");
    BOOST_TEST(json(rec.sqs(1)._body).at("Message").as_string() == "second secret");
}

BOOST_FIXTURE_TEST_CASE(publishing_needs_a_provider, fixture) {
    const auto arn = create("secret", {{"Attributes.entry.1.key", "KmsMasterKeyId"},
                                       {"Attributes.entry.1.value", "alias/aws/sns"}});
    // A front end whose service has no SSE refuses to publish in clear.
    sns::service_config c;
    c._now_ms = [this] { return now; };
    sns::sns_service plain{store, c};
    sns::front_end<allow_all> fe2{sns::front_end_config{}, auth};
    plain.attach(fe2);
    sns::front_end_request r;
    r._method = "POST";
    r._path = "/";
    r._body = "Action=Publish&Version=2010-03-31&Message=m&TopicArn=" + q::url_encode(arn);
    r._headers = {{"Host", "sns.us-east-1.amazonaws.com"},
                  {"Content-Type", "application/x-www-form-urlencoded"}};
    const auto res = fe2.handle(r);
    BOOST_TEST(res._status == 400U);
    BOOST_TEST(element(res._body, "Code") == "KMSNotFound");
}

BOOST_AUTO_TEST_CASE(seals_bind_the_topic_and_the_message) {
    std::int64_t now = 0;
    sns::sse_config c;
    c._provider =
        kythira::kms_provider::key_provider(kythira::kms_provider::local_kms_provider("pass"));
    c._now_ms = [&now] { return now; };
    sns::sns_sse sse(c);
    const std::vector<std::byte> text{std::byte{1}, std::byte{'h'}, std::byte{'i'}};
    const std::string t1 = "arn:aws:sns:us-east-1:111122223333:a";
    auto sealed = sse.seal(t1, "alias/k", "m1", text);
    BOOST_TEST(sns::is_sealed_payload(sealed));
    BOOST_TEST((sse.open(t1, "m1", sealed) == text));
    // Plaintext passes through.
    BOOST_TEST((sse.open(t1, "m1", text) == text));
    // Another message id, or a flipped byte, does not open.
    BOOST_CHECK_THROW(static_cast<void>(sse.open(t1, "m2", sealed)), sns::payload_corrupt);
    sealed.back() ^= std::byte{1};
    BOOST_CHECK_THROW(static_cast<void>(sse.open(t1, "m1", sealed)), sns::payload_corrupt);
    sealed.resize(10);
    BOOST_CHECK_THROW(static_cast<void>(sse.open(t1, "m1", sealed)), sns::payload_corrupt);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(archive)

BOOST_FIXTURE_TEST_CASE(a_replay_delivers_its_window_again_then_resumes, fixture) {
    const auto arn =
        create("ledger.fifo", {{"Attributes.entry.1.key", "FifoTopic"},
                               {"Attributes.entry.1.value", "true"},
                               {"Attributes.entry.2.key", "ArchivePolicy"},
                               {"Attributes.entry.2.value", R"({"MessageRetentionPeriod":"30"})"}});
    const auto sub_arn = subscribe(arn, "sqs", k_fifo_queue);
    std::vector<std::int64_t> at;
    for (int i = 1; i <= 6; ++i) {
        now += 1000;
        at.push_back(now);
        fifo_publish(arn, "m" + std::to_string(i), "g");
    }
    sns::delivery_worker w{state, targets, config()};
    BOOST_TEST(w.run_once()._delivered == 6U);

    const auto policy = R"({"PointType":"Timestamp","StartingPoint":")" +
                        sns::sns_timestamp(at[1]) + R"(","EndingPoint":")" +
                        sns::sns_timestamp(at[3]) + R"("})";
    auto r = call("SetSubscriptionAttributes", {{"SubscriptionArn", sub_arn},
                                                {"AttributeName", "ReplayPolicy"},
                                                {"AttributeValue", policy}});
    BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
    const auto status = [&] {
        const auto g = call("GetSubscriptionAttributes", {{"SubscriptionArn", sub_arn}});
        const auto at_key = g._body.find("<key>ReplayStatus</key>");
        BOOST_REQUIRE(at_key != std::string::npos);
        return element(g._body.substr(at_key), "value");
    };
    BOOST_TEST(status() == "Pending");
    now += 1000;
    fifo_publish(arn, "m7", "g");

    // m2 to m4 again, and m7 waits for the replay to end.
    auto stats = w.run_once();
    BOOST_TEST(stats._replays_started == 1U);
    BOOST_TEST(stats._replays_finished == 1U);
    BOOST_TEST(stats._delivered == 3U);
    std::vector<std::string> order;
    for (std::size_t i = 6; i < rec._seen.size(); ++i) {
        order.emplace_back(json(rec.sqs(i)._body).at("Message").as_string());
    }
    BOOST_TEST(order == (std::vector<std::string>{"m2", "m3", "m4"}),
               boost::test_tools::per_element());
    BOOST_TEST(status() == "Completed");

    // Then it picks up after m6, where it stood: m5 and m6 are not sent
    // twice, and the same policy does not replay again.
    stats = w.run_once();
    BOOST_TEST(stats._replays_started == 0U);
    BOOST_REQUIRE_EQUAL(rec._seen.size(), 10U);
    BOOST_TEST(json(rec.sqs(9)._body).at("Message").as_string() == "m7");

    // A policy with no ending point replays to the end of the log.
    const auto open_ended =
        R"({"PointType":"Timestamp","StartingPoint":")" + sns::sns_timestamp(at[4]) + R"("})";
    r = call("SetSubscriptionAttributes", {{"SubscriptionArn", sub_arn},
                                           {"AttributeName", "ReplayPolicy"},
                                           {"AttributeValue", open_ended}});
    BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
    stats = w.run_once();
    BOOST_TEST(stats._delivered == 3U);  // m5, m6, m7
    BOOST_TEST(json(rec.sqs(12)._body).at("Message").as_string() == "m7");
}

BOOST_FIXTURE_TEST_CASE(archive_and_replay_policies_are_checked, fixture) {
    const auto std_arn = create("plain");
    const auto std_sub = subscribe(std_arn, "sqs", k_queue);
    const auto* const replay =
        R"({"PointType":"Timestamp","StartingPoint":"2026-11-29T08:00:00Z"})";
    auto r = call("SetSubscriptionAttributes", {{"SubscriptionArn", std_sub},
                                                {"AttributeName", "ReplayPolicy"},
                                                {"AttributeValue", replay}});
    BOOST_TEST(r._status == 400U);
    r = call("SetTopicAttributes", {{"TopicArn", std_arn},
                                    {"AttributeName", "ArchivePolicy"},
                                    {"AttributeValue", R"({"MessageRetentionPeriod":"7"})"}});
    BOOST_TEST(r._status == 400U);

    const auto arn = create("audit.fifo", {{"Attributes.entry.1.key", "FifoTopic"},
                                           {"Attributes.entry.1.value", "true"}});
    for (const auto* bad : {R"({"MessageRetentionPeriod":"0"})",
                            R"({"MessageRetentionPeriod":366})", R"({"Other":"1"})", "[]"}) {
        r = call("SetTopicAttributes",
                 {{"TopicArn", arn}, {"AttributeName", "ArchivePolicy"}, {"AttributeValue", bad}});
        BOOST_TEST(r._status == 400U, bad);
    }
    r = call("SetTopicAttributes", {{"TopicArn", arn},
                                    {"AttributeName", "ArchivePolicy"},
                                    {"AttributeValue", R"({"MessageRetentionPeriod":365})"}});
    BOOST_TEST(r._status == 200U);
    const auto sub = subscribe(arn, "sqs", k_fifo_queue);
    for (const auto* bad : {R"({"PointType":"Sequence","StartingPoint":"2026-11-29T08:00:00Z"})",
                            R"({"PointType":"Timestamp","StartingPoint":"yesterday"})",
                            R"({"PointType":"Timestamp","StartingPoint":"2026-11-29T08:00:00Z",)"
                            R"("EndingPoint":"2026-11-28T08:00:00Z"})"}) {
        r = call(
            "SetSubscriptionAttributes",
            {{"SubscriptionArn", sub}, {"AttributeName", "ReplayPolicy"}, {"AttributeValue", bad}});
        BOOST_TEST(r._status == 400U, bad);
    }
    r = call(
        "SetSubscriptionAttributes",
        {{"SubscriptionArn", sub}, {"AttributeName", "ReplayPolicy"}, {"AttributeValue", replay}});
    BOOST_TEST(r._status == 200U);
}

BOOST_FIXTURE_TEST_CASE(delivered_segments_are_trimmed_unless_archived, fixture) {
    const auto plain = create("plain");
    subscribe(plain, "sqs", k_queue);
    const auto kept =
        create("kept.fifo", {{"Attributes.entry.1.key", "FifoTopic"},
                             {"Attributes.entry.1.value", "true"},
                             {"Attributes.entry.2.key", "ArchivePolicy"},
                             {"Attributes.entry.2.value", R"({"MessageRetentionPeriod":"1"})"}});
    subscribe(kept, "sqs", k_fifo_queue);
    const std::string body(400, 'x');
    for (int i = 0; i < 40; ++i) {
        publish(plain, body + std::to_string(i));
        publish(kept, body + std::to_string(i),
                {{"MessageGroupId", "g"}, {"MessageDeduplicationId", "d" + std::to_string(i)}});
    }
    const auto first = [&](std::string_view name) {
        const auto id = store.find_topic(k_account, name)->_id;
        const auto recs = state.read(id, 0, 1, 1);
        return recs.empty() ? 0U : recs.front()._seq;
    };
    sns::delivery_worker w{state, targets, config()};
    auto stats = w.run_once();  // trims before it delivers: nothing yet
    BOOST_TEST(stats._delivered == 80U);
    BOOST_TEST(stats._trims == 0U);

    now += 30'000;  // not yet time to trim again
    BOOST_TEST(w.run_once()._trims == 0U);
    now += 30'000;
    BOOST_TEST(w.run_once()._trims == 1U);
    BOOST_TEST(first("plain") > 1U);
    BOOST_TEST(first("kept.fifo") == 1U);

    now += sns::k_ms_per_day;
    BOOST_TEST(w.run_once()._trims == 1U);
    BOOST_TEST(first("kept.fifo") > 1U);
}

BOOST_AUTO_TEST_CASE(timestamps_and_policies_parse) {
    BOOST_TEST(sns::parse_sns_timestamp("1970-01-01T00:00:01Z").value_or(0) == 1000);
    BOOST_TEST((sns::parse_sns_timestamp("2026-11-18T17:52:56.583Z") ==
                std::optional<std::int64_t>(1'795'024'376'583)));
    BOOST_TEST((sns::parse_sns_timestamp("2026-11-18T17:52:56.5+00:00") ==
                std::optional<std::int64_t>(1'795'024'376'500)));
    BOOST_TEST(!sns::parse_sns_timestamp("2026-11-18T17:52:56+01:00"));
    BOOST_TEST(!sns::parse_sns_timestamp("2026-13-18T17:52:56Z"));
    BOOST_TEST(!sns::parse_sns_timestamp("2026-11-18"));
    BOOST_TEST((sns::archive_retention_ms(R"({"MessageRetentionPeriod":"2"})") ==
                std::optional<std::int64_t>(2 * sns::k_ms_per_day)));
    BOOST_TEST(!sns::archive_retention_ms(R"({"MessageRetentionPeriod":"-1"})"));
    BOOST_TEST(sns::replay_policy_id("a") != sns::replay_policy_id("b"));
    BOOST_TEST(sns::replay_status("", 1, {}).empty());
    sns::replay_record r{._policy_id = sns::replay_policy_id("p"), ._end_seq = 3};
    BOOST_TEST(sns::replay_status("p", 2, {r}) == "Pending");
    BOOST_TEST(sns::replay_status("p", 1, {r}) == "In progress");
    r._done = true;
    BOOST_TEST(sns::replay_status("p", 1, {r}) == "Completed");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(delivery_membership)

BOOST_FIXTURE_TEST_CASE(a_delivery_node_announces_reports_its_backlog_and_drains, fixture) {
    namespace L = kythira::layers;
    const auto arn = create("orders", {});
    subscribe(arn, "sqs", k_queue);
    sns::delivery_worker w{state, targets, config("node-a")};
    std::int64_t cpu = 0;
    sns::delivery_membership m{state, w,
                               sns::delivery_member_config{._id = "node-a",
                                                           ._address = "http://a:9911",
                                                           ._placement_group = "zone-1",
                                                           ._interval = std::chrono::seconds(5)},
                               [this] { return now; }, [&cpu] { return cpu; }};

    // A pass that delivered what was published, then the first report.
    publish(arn, "m1");
    now += 250;
    auto totals = w.run_once();
    BOOST_TEST(totals._delivered == 1U);
    BOOST_TEST(totals._latency_samples == 1U);
    m.after_pass(totals);
    BOOST_TEST(m.announced());
    auto members = state.layer_members();
    BOOST_TEST_REQUIRE(members.size() == 1U);
    BOOST_TEST(members[0].roles.has(L::role::delivery));
    BOOST_TEST(members[0].placement_group == "zone-1");
    BOOST_TEST(members[0].load.latency_ms == 250.0);
    // What the pass found waiting when it began.
    BOOST_TEST(members[0].load.backlog == 1U);

    // Before the interval, nothing is written.
    m.after_pass(totals);
    BOOST_TEST(m.reports() == 1U);

    // The backlog is what a pass found waiting when it began: two
    // messages published since the cursor.
    publish(arn, "m2");
    publish(arn, "m3");
    now += 5'000;
    cpu += 1'000;
    totals += w.run_once();
    BOOST_TEST(w.backlog() == 2U);
    m.after_pass(totals);
    members = state.layer_members();
    BOOST_TEST(members[0].load.backlog == 2U);
    BOOST_TEST(members[0].load.cpu > 0.0);
    BOOST_TEST(m.reports() == 2U);

    // An operator (or the capacity controller) drains it: the next report
    // gives the lease back, takes nothing new, and marks it drained.
    BOOST_TEST((state
                    .submit(sns::layer_membership_command{
                        ._command = L::layer_membership_core::encode_drain(
                            "node-a", L::drain_state::draining)})
                    ->_status == sns::apply_status::ok));
    now += 5'000;
    m.after_pass(totals);
    BOOST_TEST(w.draining());
    BOOST_TEST(w.held().empty());
    BOOST_TEST((state.layer_members()[0].drain == L::drain_state::drained));
    BOOST_TEST(w.run_once()._leases_acquired == 0U);
    // Another worker takes the partition at once.
    sns::delivery_worker b{state, targets, config("node-b")};
    BOOST_TEST(b.run_once()._leases_acquired == 1U);

    // Back to serving: it takes partitions again (once b lets go).
    BOOST_TEST((state
                    .submit(sns::layer_membership_command{
                        ._command = L::layer_membership_core::encode_drain(
                            "node-a", L::drain_state::serving)})
                    ->_status == sns::apply_status::ok));
    now += 5'000;
    m.after_pass(totals);
    BOOST_TEST(!w.draining());
    b.release_all();
    BOOST_TEST(w.run_once()._leases_acquired == 1U);

    // A clean stop leaves the list.
    w.release_all();
    BOOST_TEST(m.leave());
    BOOST_TEST(state.layer_members().empty());
    // Gone from the list: the next report announces again.
    now += 5'000;
    m.after_pass(totals);
    BOOST_TEST(!m.announced());
    now += 5'000;
    m.after_pass(totals);
    BOOST_TEST(m.announced());
    BOOST_TEST(state.layer_members().size() == 1U);
}

BOOST_AUTO_TEST_SUITE_END()
