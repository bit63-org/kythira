// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// A node without the data role (`.kiro/specs/sns-compatible-notifications/`
// task 9, Requirement 10.2): `remote_topic_store` commits and reads through
// data nodes' internal routes. Here the "network" is a function that plays
// three data nodes over one real topic state and publish log: one that is
// down, a follower whose replica lags (it refuses commits, and reads it has
// not reached), and the leader. The whole API runs through the front end
// on the remote store, a delivery worker takes messages out through it,
// and every named read round-trips the wire.

#define BOOST_TEST_MODULE sns_remote_store_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_data_access.hpp>
#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_remote_store.hpp>
#include <kythira/sns/sns_service.hpp>

#include <raft/record_segment_store.hpp>

#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace sns = kythira::sns;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;
namespace q = kythira::aws_query;

namespace {

constexpr std::string_view k_account = "111122223333";
const std::string k_queue = "arn:aws:sqs:us-east-1:111122223333:inbox";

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
                ("sns_remote_store_test_" + std::to_string(::getpid()) + "_" + std::to_string(++n));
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

auto as_bytes(const std::string& s) -> std::span<const std::byte> {
    return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
}

/// Three data nodes over one topic state: `down` never answers, `lagging`
/// follows at `lag_index` (no commits; reads only up to there), `leader`
/// commits and answers everything.
struct data_layer {
    temp_dir dir;
    std::unique_ptr<kythira::record_segment_store> segments = [this] {
        kythira::record_segment_store_options o;
        o._data_dir = dir._path;
        o._barriers_enabled = false;
        return std::make_unique<kythira::record_segment_store>(o);
    }();
    sns::local_topic_store<> store{segments.get()};
    sns::local_delivery_state<> state{store};
    std::uint64_t lag_index = 0;
    std::map<std::string, int> calls;

    auto call(const std::string& url, std::string_view path, const std::string& body)
        -> std::optional<sns::peer_answer> {
        ++calls[url + std::string(path)];
        if (url == "http://down") {
            return std::nullopt;
        }
        const bool leader = url == "http://leader";
        if (path == sns::forward::k_propose_path) {
            if (!leader) {
                return sns::peer_answer{._status = 503};
            }
            const auto bytes = as_bytes(body);
            const auto r = store.submit(sns::decode_command({bytes.begin(), bytes.end()}));
            if (!r) {
                return sns::peer_answer{._status = 503};
            }
            const auto result = sns::encode_result(*r);
            return sns::peer_answer{
                ._status = 200,
                ._body = sns::forward::encode_committed(
                    {._applied_index = store.machine().last_applied_index(), ._result = result})};
        }
        if (path == sns::data_wire::k_query_path) {
            const auto read = sns::decode_read(as_bytes(body));
            const auto at = leader ? store.machine().last_applied_index() : lag_index;
            if (read._min_index > at) {
                return sns::peer_answer{._status = 503};
            }
            const auto out = sns::answer_read(store, state, read);
            return sns::peer_answer{
                ._status = 200,
                ._body = std::string(reinterpret_cast<const char*>(out.data()), out.size())};
        }
        return sns::peer_answer{._status = 404};
    }
};

struct fixture {
    data_layer data;
    sns::remote_topic_store remote{
        {"http://down", "http://lagging", "http://leader"},
        [this](const std::string& url, std::string_view path, const std::string& body) {
            return data.call(url, path, body);
        }};
    allow_all auth;
    sns::front_end<allow_all> fe{sns::front_end_config{}, auth};
    std::int64_t now = 1'763'467'200'000;
    sns::sns_service service{remote, [this] {
                                 sns::service_config c;
                                 c._now_ms = [this] { return now; };
                                 return c;
                             }()};
    std::vector<sns::delivery_request> seen;
    sns::delivery_targets targets = [this] {
        sns::delivery_targets t;
        t._kythira_sqs = [this](const sns::sqs_delivery& d) {
            seen.emplace_back(d);
            return sns::delivery_result::ok();
        };
        return t;
    }();

    fixture() { service.attach(fe); }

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
};

}  // namespace

BOOST_AUTO_TEST_SUITE(remote_store)

BOOST_FIXTURE_TEST_CASE(the_api_runs_on_a_node_without_a_replica, fixture) {
    auto r = call("CreateTopic", {{"Name", "orders"}});
    BOOST_TEST_REQUIRE(r._status == 200U, r._body);
    const auto arn = element(r._body, "TopicArn");
    // The commit skipped the node that is down and the follower that
    // refused it, and went to the leader.
    BOOST_TEST(data.calls["http://down/_kythira/sns/v1/propose"] == 1);
    BOOST_TEST(data.calls["http://lagging/_kythira/sns/v1/propose"] == 1);
    BOOST_TEST(remote.seen_index() >= 1U);

    // The lagging follower has not reached the create: reads skip it.
    r = call("GetTopicAttributes", {{"TopicArn", arn}});
    BOOST_TEST_REQUIRE(r._status == 200U, r._body);
    BOOST_TEST(data.calls["http://lagging/_kythira/sns/v1/query"] >= 1);

    r = call("Subscribe", {{"TopicArn", arn}, {"Protocol", "sqs"}, {"Endpoint", k_queue}});
    BOOST_TEST_REQUIRE(r._status == 200U, r._body);
    const auto sub = element(r._body, "SubscriptionArn");
    r = call("ListSubscriptionsByTopic", {{"TopicArn", arn}});
    BOOST_TEST(element(r._body, "SubscriptionArn") == sub);
    r = call("ListTopics");
    BOOST_TEST(element(r._body, "TopicArn") == arn);
    r = call("Publish", {{"TopicArn", arn}, {"Message", "hello"}});
    BOOST_TEST_REQUIRE(r._status == 200U, r._body);

    // A delivery worker over the remote store takes the message out and
    // commits its cursor through the leader.
    sns::delivery_config dc;
    dc._owner = "delivery-1";
    dc._now_ms = [this] { return now; };
    sns::delivery_worker w{remote, targets, dc};
    const auto stats = w.run_once();
    BOOST_TEST(stats._leases_acquired == 1U);
    BOOST_TEST(stats._delivered == 1U);
    BOOST_TEST(seen.size() == 1U);
    BOOST_TEST(data.state.cursor(1, 0) == 1U);
    BOOST_TEST(w.run_once()._delivered == 0U);
}

BOOST_FIXTURE_TEST_CASE(every_named_read_round_trips, fixture) {
    const auto arn = element(call("CreateTopic", {{"Name", "orders"}})._body, "TopicArn");
    call("Subscribe", {{"TopicArn", arn}, {"Protocol", "sqs"}, {"Endpoint", k_queue}});
    call("Publish", {{"TopicArn", arn}, {"Message", "m1"}});
    call("Publish", {{"TopicArn", arn}, {"Message", "m2"}});
    sns::delivery_config dc;
    dc._owner = "delivery-1";
    dc._now_ms = [this] { return now; };
    sns::delivery_worker w{remote, targets, dc};
    BOOST_TEST_REQUIRE(w.run_once()._delivered == 2U);

    const sns::topic_store& local_topics = data.store;
    const sns::delivery_state& local = data.state;
    BOOST_TEST((remote.find_topic(std::string(k_account), "orders") ==
                local_topics.find_topic(std::string(k_account), "orders")));
    BOOST_TEST(!remote.find_topic(std::string(k_account), "absent").has_value());
    BOOST_TEST((remote.list_topics(std::string(k_account), "", 10) ==
                local_topics.list_topics(std::string(k_account), "", 10)));
    BOOST_TEST((remote.subscriptions_of(1) == local_topics.subscriptions_of(1)));
    BOOST_TEST((remote.find_subscription(1) == local_topics.find_subscription(1)));
    BOOST_TEST((remote.topic_by_id(1) == local_topics.topic_by_id(1)));
    BOOST_TEST((remote.subscriptions_after(0, 10) == local_topics.subscriptions_after(0, 10)));
    BOOST_TEST((remote.replays_of(1) == local_topics.replays_of(1)));
    BOOST_TEST((remote.topic_ids() == local.topic_ids()));
    const sns::delivery_partition dp{1, 0, 0};
    BOOST_TEST((remote.subscriptions_in(dp) == local.subscriptions_in(dp)));
    BOOST_TEST(remote.cursor(1, 0) == 2U);
    BOOST_TEST((remote.retries_of(1, 0) == local.retries_of(1, 0)));
    BOOST_TEST(remote.last_seq(1, 0) == 2U);
    BOOST_TEST((remote.read(1, 0, 1, 10) == local.read(1, 0, 1, 10)));
    BOOST_TEST(remote.read(1, 0, 1, 10).size() == 2U);
    BOOST_TEST((remote.replay(1, 0) == local.replay(1, 0)));
    BOOST_TEST(remote.first_seq_at(1, 0, 0) == local.first_seq_at(1, 0, 0));
    const auto lease = remote.lease_of(dp);
    BOOST_TEST_REQUIRE(lease.has_value());
    BOOST_TEST(lease->_owner == "delivery-1");
    BOOST_TEST((lease == local.lease_of(dp)));
}

BOOST_AUTO_TEST_CASE(a_data_layer_out_of_reach_answers_like_no_replica) {
    int calls = 0;
    sns::remote_topic_store remote{{"http://a", "http://b"},
                                   [&calls](const std::string&, std::string_view,
                                            const std::string&) -> std::optional<sns::peer_answer> {
                                       ++calls;
                                       return std::nullopt;
                                   }};
    sns::create_topic_command c;
    c._account = std::string(k_account);
    c._name = "t";
    c._partitions = 1;
    c._delivery_buckets = 1;
    BOOST_TEST(!remote.submit(c).has_value());
    BOOST_TEST(calls == 2);
    BOOST_TEST(!remote.find_topic(std::string(k_account), "t").has_value());
    BOOST_TEST(remote.topic_ids().empty());
    BOOST_TEST(remote.first_seq_at(1, 0, 0) == 1U);
    BOOST_TEST(remote.failures() == 4U);  // the commit and three reads
    BOOST_CHECK_THROW(
        sns::remote_topic_store(
            {}, [](const auto&, auto, const auto&) { return std::optional<sns::peer_answer>{}; }),
        std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(reads_encode_exactly_and_refuse_garbage) {
    sns::data_read r{._kind = sns::data_read::kind::read_log, ._min_index = 7};
    r._account = "a";
    r._name = "n";
    r._id = 3;
    r._partition = 2;
    r._bucket = 1;
    r._from = 9;
    r._limit = 50;
    r._timestamp_ms = -4;
    const auto bytes = sns::encode_read(r);
    BOOST_TEST((sns::decode_read(bytes) == r));
    auto bad = bytes;
    bad[0] = std::byte{0};
    BOOST_CHECK_THROW((void)sns::decode_read(bad), sns::sns_codec_error);
    bad[0] = std::byte{sns::data_read::k_max_kind + 1};
    BOOST_CHECK_THROW((void)sns::decode_read(bad), sns::sns_codec_error);
    auto longer = bytes;
    longer.push_back(std::byte{0});
    BOOST_CHECK_THROW((void)sns::decode_read(longer), sns::sns_codec_error);
    BOOST_CHECK_THROW(
        (void)sns::decode_read(std::span<const std::byte>(bytes.data(), bytes.size() - 1)),
        sns::sns_codec_error);
}

BOOST_FIXTURE_TEST_CASE(answers_are_capped_whatever_the_caller_asks, fixture) {
    const auto arn = element(call("CreateTopic", {{"Name", "orders"}})._body, "TopicArn");
    for (int i = 0; i < 3; ++i) {
        call("Publish", {{"TopicArn", arn}, {"Message", "m" + std::to_string(i)}});
    }
    sns::data_read r{._kind = sns::data_read::kind::read_log, ._id = 1};
    r._from = 1;
    r._limit = ~std::uint64_t{0};
    const auto out = sns::answer_read(data.store, data.state, r);
    kythira::sns::codec::reader in(out);
    BOOST_TEST(in.u32() == 3U);  // all there is, without reserving 2^64
}

BOOST_AUTO_TEST_SUITE_END()
