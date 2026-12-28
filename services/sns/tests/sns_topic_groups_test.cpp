// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Topics spread over several groups (`.kiro/specs/sns-compatible-notifications/`
// task 9, Requirement 10.1): `topic_groups` routes every command to one
// group, ids name their group, and the service and a delivery worker over
// `grouped_topic_store` (three local groups, one publish log store) answer
// and deliver as one group would: lists merged across groups with the same
// pages and tokens, subscriptions and publishes in their topic's group,
// and the member list and signing keys in the home group.

#define BOOST_TEST_MODULE sns_topic_groups_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_data_access.hpp>
#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_topic_groups.hpp>

#include <raft/record_segment_store.hpp>

#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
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
constexpr std::uint32_t k_groups = 3;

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
                ("sns_topic_groups_test_" + std::to_string(::getpid()) + "_" + std::to_string(++n));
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

auto element(const std::string& xml, std::string_view tag, std::size_t from = 0) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open, from);
    const auto b = xml.find(close, a);
    if (a == std::string::npos || b == std::string::npos) {
        return {};
    }
    return xml.substr(a + open.size(), b - a - open.size());
}

auto elements(const std::string& xml, std::string_view tag) -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto open = "<" + std::string(tag) + ">";
    for (auto at = xml.find(open); at != std::string::npos; at = xml.find(open, at + 1)) {
        out.push_back(element(xml, tag, at));
    }
    return out;
}

struct fixture {
    temp_dir dir;
    std::unique_ptr<kythira::record_segment_store> segments = [this] {
        kythira::record_segment_store_options o;
        o._data_dir = dir._path;
        o._barriers_enabled = false;
        return std::make_unique<kythira::record_segment_store>(o);
    }();
    sns::topic_groups groups{k_groups};
    // One publish log store for every group: ids, and so stream names,
    // never repeat across groups.
    std::vector<std::unique_ptr<sns::local_topic_store<>>> stores = [this] {
        std::vector<std::unique_ptr<sns::local_topic_store<>>> v;
        for (std::uint32_t g = 0; g < k_groups; ++g) {
            v.push_back(
                std::make_unique<sns::local_topic_store<>>(segments.get(), groups.id_space(g)));
        }
        return v;
    }();
    std::vector<std::unique_ptr<sns::local_delivery_state<>>> states = [this] {
        std::vector<std::unique_ptr<sns::local_delivery_state<>>> v;
        for (auto& s : stores) {
            v.push_back(std::make_unique<sns::local_delivery_state<>>(*s));
        }
        return v;
    }();
    sns::grouped_topic_store grouped{
        groups, [this] {
            std::vector<sns::topic_group_store> v;
            for (std::uint32_t g = 0; g < k_groups; ++g) {
                v.push_back({._topics = stores[g].get(), ._delivery = states[g].get()});
            }
            return v;
        }()};
    std::int64_t now = 1'763'467'200'000;

    allow_all auth;
    sns::front_end<allow_all> fe{sns::front_end_config{}, auth};
    sns::sns_service service{grouped, [this] {
                                 sns::service_config c;
                                 c._now_ms = [this] { return now; };
                                 return c;
                             }()};

    std::vector<sns::sqs_delivery> delivered;
    sns::delivery_targets targets = [this] {
        sns::delivery_targets t;
        t._kythira_sqs = [this](const sns::sqs_delivery& d) {
            delivered.push_back(d);
            return sns::delivery_result::ok();
        };
        return t;
    }();

    fixture() { service.attach(fe); }

    auto config() -> sns::delivery_config {
        sns::delivery_config c;
        c._owner = "node-1";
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

    auto create(std::string_view name) -> std::string {
        const auto r = call("CreateTopic", {{"Name", std::string(name)}});
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
        return element(r._body, "TopicArn");
    }

    auto subscribe(const std::string& arn, const std::string& queue) -> std::string {
        const auto r = call("Subscribe", {{"TopicArn", arn},
                                          {"Protocol", "sqs"},
                                          {"Endpoint", queue},
                                          {"Attributes.entry.1.key", "RawMessageDelivery"},
                                          {"Attributes.entry.1.value", "true"}});
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
        return element(r._body, "SubscriptionArn");
    }

    /// Every page of a list call, following NextToken.
    auto all_pages(std::string_view action, std::string_view tag,
                   std::vector<std::pair<std::string, std::string>> params = {},
                   std::size_t* pages = nullptr) -> std::vector<std::string> {
        std::vector<std::string> out;
        std::string token;
        std::size_t n = 0;
        do {
            auto p = params;
            if (!token.empty()) {
                p.emplace_back("NextToken", token);
            }
            const auto r = call(action, p);
            BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
            const auto page = elements(r._body, tag);
            out.insert(out.end(), page.begin(), page.end());
            token = element(r._body, "NextToken");
            ++n;
        } while (!token.empty());
        if (pages != nullptr) {
            *pages = n;
        }
        return out;
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(routing)

BOOST_AUTO_TEST_CASE(the_count_is_bounded) {
    BOOST_CHECK_THROW(sns::topic_groups{0}, std::invalid_argument);
    BOOST_CHECK_THROW(sns::topic_groups{sns::k_max_topic_groups + 1}, std::invalid_argument);
    BOOST_CHECK_NO_THROW(sns::topic_groups{sns::k_max_topic_groups});
    sns::topic_state_machine<> sm;
    BOOST_CHECK_THROW(sm.set_id_space({._stride = 3, ._offset = 3}), std::invalid_argument);
    BOOST_CHECK_THROW(sm.set_id_space({._stride = 0, ._offset = 0}), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(one_group_takes_everything_and_keeps_its_ids) {
    const sns::topic_groups one{1};
    BOOST_TEST(one.group_of_name("a", "b") == 0U);
    BOOST_TEST(one.group_of_id(17) == 0U);
    const auto space = one.id_space(0);
    BOOST_TEST(space.id(1) == 1U);
    BOOST_TEST(space.id(2) == 2U);
}

BOOST_AUTO_TEST_CASE(every_command_goes_to_its_topics_group) {
    const sns::topic_groups g{5};
    const auto home = g.group_of_name("111122223333", "orders");
    BOOST_TEST(g.group_of(sns::create_topic_command{._account = "111122223333",
                                                    ._name = "orders"}) == home);
    BOOST_TEST(g.group_of(sns::publish_command{._account = "111122223333", ._name = "orders"}) ==
               home);
    BOOST_TEST(g.group_of(sns::unsubscribe_command{._subscription_id = 12}) == 2U);
    BOOST_TEST(g.group_of(sns::acquire_lease_command{._partition = {._topic_id = 13}}) == 3U);
    BOOST_TEST(g.group_of(sns::trim_log_command{._topic_id = 14}) == 4U);
    BOOST_TEST(g.group_of(sns::seal_log_command{._topic_id = 16}) == 1U);
    BOOST_TEST(g.group_of(sns::forget_tiered_command{._stream = "t/18/2"}) == 3U);
    BOOST_TEST(g.group_of(sns::add_signing_key_command{}) == sns::k_home_topic_group);
    BOOST_TEST(g.group_of(sns::layer_membership_command{}) == sns::k_home_topic_group);
    BOOST_TEST(sns::topic_groups::stream_topic_id("t/42/0") == 42U);
    BOOST_TEST(sns::topic_groups::stream_topic_id("x/42/0") == 0U);
    BOOST_TEST(sns::topic_groups::stream_topic_id("t/") == 0U);
}

BOOST_AUTO_TEST_CASE(names_spread_and_the_hash_is_fixed) {
    const sns::topic_groups g{4};
    std::vector<int> per(4, 0);
    for (int i = 0; i < 400; ++i) {
        ++per[g.group_of_name("111122223333", "topic-" + std::to_string(i))];
    }
    for (const int n : per) {
        BOOST_TEST(n > 60);
    }
    // Every node must route alike, in every build: pin the hash. FNV-1a
    // 64 of the one NUL between an empty account and name.
    BOOST_TEST(g.group_of_name("", "") ==
               static_cast<std::uint32_t>(0xaf63'bd4c'8601'b7dfULL % 4U));
    // The separator keeps account and name apart.
    const sns::topic_groups big{64};
    int differ = 0;
    for (int i = 0; i < 20; ++i) {
        const auto n = std::to_string(i);
        if (big.group_of_name("1111" + n, "2222") != big.group_of_name("1111", n + "2222")) {
            ++differ;
        }
    }
    BOOST_TEST(differ > 10);
}

BOOST_AUTO_TEST_CASE(group_keys_tile_the_key_space) {
    BOOST_TEST(sns::topic_group_key(0, 1) == "sns");
    const auto whole = sns::topic_group_range_of(0, 1);
    BOOST_TEST(!whole._start.has_value());
    BOOST_TEST(!whole._end.has_value());
    constexpr std::uint32_t n = 12;
    for (std::uint32_t g = 0; g < n; ++g) {
        const auto key = sns::topic_group_key(g, n);
        const auto r = sns::topic_group_range_of(g, n);
        BOOST_TEST((!r._start || *r._start <= key));
        BOOST_TEST((!r._end || key < *r._end));
        if (g + 1 < n) {
            BOOST_TEST(*r._end == *sns::topic_group_range_of(g + 1, n)._start);
        }
    }
    BOOST_TEST(!sns::topic_group_range_of(0, n)._start.has_value());
    BOOST_TEST(!sns::topic_group_range_of(n - 1, n)._end.has_value());
}

BOOST_AUTO_TEST_CASE(a_read_names_its_group_and_an_older_one_reads_group_zero) {
    sns::data_read q{._kind = sns::data_read::kind::find_topic};
    q._account = "a";
    q._name = "b";
    const auto plain = sns::decode_read(sns::encode_read(q));
    BOOST_TEST(plain._groups == 0U);
    BOOST_TEST(plain._group == 0U);
    q._group = 2;
    q._groups = 3;
    BOOST_TEST((sns::decode_read(sns::encode_read(q)) == q));
    q._group = 3;
    BOOST_CHECK_THROW(static_cast<void>(sns::decode_read(sns::encode_read(q))),
                      sns::sns_codec_error);
}

BOOST_AUTO_TEST_CASE(placement_spreads_replicas_and_leaves_none_out) {
    const std::vector<int> voters{5, 1, 4, 2, 3};
    BOOST_TEST((sns::topic_group_placement(7, voters, 0) == std::vector<int>{1, 2, 3, 4, 5}));
    BOOST_TEST((sns::topic_group_placement(7, voters, 9) == std::vector<int>{1, 2, 3, 4, 5}));
    BOOST_TEST((sns::topic_group_placement(0, voters, 3) == std::vector<int>{1, 2, 3}));
    BOOST_TEST((sns::topic_group_placement(4, voters, 3) == std::vector<int>{5, 1, 2}));
    // Over as many groups as voters, every voter holds `replicas` groups
    // and is the first of one.
    std::map<int, int> held;
    std::set<int> first;
    for (std::uint32_t g = 0; g < 5; ++g) {
        const auto v = sns::topic_group_placement(g, voters, 3);
        first.insert(v.front());
        for (const auto id : v) {
            ++held[id];
        }
    }
    BOOST_TEST(first.size() == 5U);
    for (const auto& [id, n] : held) {
        BOOST_TEST(n == 3, id);
    }
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(over_three_groups)

BOOST_FIXTURE_TEST_CASE(topics_land_in_their_group_with_ids_that_name_it, fixture) {
    for (int i = 0; i < 30; ++i) {
        create("t-" + std::to_string(i));
    }
    std::uint32_t used = 0;
    for (std::uint32_t g = 0; g < k_groups; ++g) {
        const auto& sm = stores[g]->machine();
        used += sm.topic_count() > 0 ? 1U : 0U;
        for (const auto id : sm.topic_ids()) {
            BOOST_TEST(id % k_groups == g);
            BOOST_TEST(groups.group_of_name(k_account, sm.topic_by_id(id)->_name) == g);
        }
    }
    BOOST_TEST(used == k_groups);
    BOOST_TEST(grouped.topic_ids().size() == 30U);
    const auto t = grouped.find_topic(k_account, "t-7");
    BOOST_REQUIRE(t.has_value());
    BOOST_TEST(grouped.topic_by_id(t->_id)->_name == "t-7");
}

BOOST_FIXTURE_TEST_CASE(a_group_not_held_here_is_read_and_written_elsewhere, fixture) {
    // Group 1 held "elsewhere": a second set of stores stands in for its
    // replicas on other nodes, and this node's own replica of it is
    // reached only while _hosted says so.
    fixture elsewhere;
    bool hosted = false;
    std::vector<sns::topic_group_store> v;
    for (std::uint32_t g = 0; g < k_groups; ++g) {
        v.push_back({._topics = stores[g].get(), ._delivery = states[g].get()});
    }
    v[1]._hosted = [&hosted] { return hosted; };
    v[1]._fallback_topics = elsewhere.stores[1].get();
    v[1]._fallback_delivery = elsewhere.states[1].get();
    sns::grouped_topic_store hybrid{groups, v};
    sns::sns_service svc{hybrid, [this] {
                             sns::service_config c;
                             c._now_ms = [this] { return now; };
                             return c;
                         }()};
    sns::front_end<allow_all> front{sns::front_end_config{}, auth};
    svc.attach(front);
    for (int i = 0; i < 12; ++i) {
        sns::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = "Action=CreateTopic&Version=2010-03-31&Name=h-" + std::to_string(i);
        r._headers = {{"Host", "sns.us-east-1.amazonaws.com"},
                      {"Content-Type", "application/x-www-form-urlencoded"}};
        BOOST_REQUIRE_EQUAL(front.handle(r)._status, 200U);
    }
    BOOST_TEST(stores[1]->machine().topic_count() == 0U);
    BOOST_TEST(elsewhere.stores[1]->machine().topic_count() > 0U);
    BOOST_TEST(hybrid.topic_ids().size() == 12U);
    // The replica arrives (empty here: a real one would have caught up):
    // calls go to it from then on.
    hosted = true;
    BOOST_TEST(hybrid.topic_ids().size() == 12U - elsewhere.stores[1]->machine().topic_count());
    BOOST_CHECK_THROW((sns::grouped_topic_store{groups,
                                                [&] {
                                                    auto half = v;
                                                    half[1]._fallback_delivery = nullptr;
                                                    return half;
                                                }()}),
                      std::invalid_argument);
}

BOOST_FIXTURE_TEST_CASE(a_replica_behind_this_nodes_commits_answers_only_once_it_catches_up,
                        fixture) {
    // A node delivers a group it reaches at the other data nodes, then an
    // evacuation makes it a voter of that group while its new replica is
    // still applying entries behind the cursor this node just committed
    // there. Read then, the replica showed the old cursor and the message
    // went out again (sns_module_test's groups_placed_apart case, under
    // load). It answers only once it has applied that far.
    fixture elsewhere;  // the group's replicas on the other data nodes
    fixture replica;    // this node's own, behind them
    std::string name;
    for (int i = 0; name.empty(); ++i) {
        if (groups.group_of_name(k_account, "behind-" + std::to_string(i)) == 1) {
            name = "behind-" + std::to_string(i);
        }
    }
    // Both hold the topic, its subscription and one message; the lease
    // and cursor this node's worker commits reach only the others.
    std::string arn;
    for (auto* f : {&elsewhere, &replica}) {
        arn = f->create(name);
        f->subscribe(arn, k_queue);
        const auto r = f->call("Publish", {{"TopicArn", arn}, {"Message", "once"}});
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
    }
    const auto& others = elsewhere.stores[1]->machine();
    const auto& mine = replica.stores[1]->machine();
    const auto topic = elsewhere.grouped.find_topic(k_account, name).value();
    const auto sub = elsewhere.grouped.subscriptions_of(topic._id).front()._id;

    bool hosted = false;
    std::uint64_t asked = 0;
    std::vector<sns::topic_group_store> v;
    for (std::uint32_t g = 0; g < k_groups; ++g) {
        v.push_back({._topics = stores[g].get(), ._delivery = states[g].get()});
    }
    v[1]._topics = replica.stores[1].get();
    v[1]._delivery = replica.states[1].get();
    v[1]._hosted = [&hosted] { return hosted; };
    v[1]._fallback_topics = elsewhere.stores[1].get();
    v[1]._fallback_delivery = elsewhere.states[1].get();
    v[1]._applied = [&mine] { return std::uint64_t{mine.last_applied_index()}; };
    // Every commit the others hold past the topic's making is this node's.
    v[1]._floor = [&others] { return std::uint64_t{others.last_applied_index()}; };
    v[1]._fallback_at_least = [&asked](std::uint64_t i) { asked = std::max(asked, i); };
    sns::grouped_topic_store hybrid{groups, v};
    sns::delivery_worker w{hybrid, targets, config()};

    BOOST_TEST(w.run_once()._delivered == 1U);
    BOOST_TEST(others.cursor(sub, 0) == 1U);
    BOOST_TEST(mine.cursor(sub, 0) == 0U);
    BOOST_TEST(asked >= mine.last_applied_index());

    // The replica becomes a voter, behind: the others still answer.
    hosted = true;
    BOOST_TEST(w.run_once()._delivered == 0U);
    BOOST_TEST(delivered.size() == 1U);
    BOOST_TEST(hybrid.cursor(sub, 0) == 1U);

    // It applies what the worker committed (its lease, the log's trim,
    // the cursor): from then on it answers, and a message it holds is
    // delivered from it.
    const sns::delivery_partition dp{topic._id, 0, 0};
    BOOST_REQUIRE(replica.states[1]
                      ->submit(sns::trim_log_command{
                          ._topic_id = topic._id, ._now_ms = now, ._retention_ms = 86'400'000})
                      .has_value());
    const auto lease = replica.states[1]->submit(sns::acquire_lease_command{
        ._partition = dp, ._owner = "node-1", ._now_ms = now, ._duration_ms = 30'000});
    BOOST_REQUIRE(lease.has_value());
    BOOST_REQUIRE(lease->_id == others.lease(dp)->_token);
    sns::commit_delivery_command c{._partition = dp, ._owner = "node-1", ._token = lease->_id};
    c._cursors.push_back({sub, 1});
    BOOST_REQUIRE(replica.states[1]->submit(c).has_value());
    BOOST_REQUIRE(mine.last_applied_index() >= others.last_applied_index());
    BOOST_REQUIRE(replica.call("Publish", {{"TopicArn", arn}, {"Message", "local"}})._status ==
                  200U);
    BOOST_TEST(w.run_once()._delivered == 1U);
    BOOST_REQUIRE(delivered.size() == 2U);
    BOOST_TEST(delivered.back()._body == "local");
    BOOST_TEST(mine.cursor(sub, 0) == 2U);
    BOOST_TEST(others.cursor(sub, 0) == 1U);
}

BOOST_FIXTURE_TEST_CASE(list_topics_pages_across_groups_as_one_group_would, fixture) {
    std::set<std::string> want;
    for (int i = 0; i < 230; ++i) {
        const auto arn = create("topic-" + std::to_string(1000 + i));
        want.insert(arn);
    }
    std::size_t pages = 0;
    const auto got = all_pages("ListTopics", "TopicArn", {}, &pages);
    BOOST_TEST(pages == 3U);  // 100, 100, 30: SNS's page size
    BOOST_TEST(got.size() == want.size());
    BOOST_TEST(std::ranges::is_sorted(got));
    BOOST_TEST((std::set<std::string>(got.begin(), got.end()) == want));
}

BOOST_FIXTURE_TEST_CASE(subscriptions_live_with_their_topic_and_list_across_groups, fixture) {
    std::vector<std::string> subs;
    for (int i = 0; i < 12; ++i) {
        const auto arn = create("s-" + std::to_string(i));
        for (int j = 0; j < 10; ++j) {
            subs.push_back(
                subscribe(arn, k_queue + "-" + std::to_string(i) + "-" + std::to_string(j)));
        }
    }
    for (std::uint32_t g = 0; g < k_groups; ++g) {
        const auto& sm = stores[g]->machine();
        for (const auto id : sm.topic_ids()) {
            for (const auto* s : sm.subscriptions_of(id)) {
                BOOST_TEST(s->_id % k_groups == g);
            }
        }
    }
    std::size_t pages = 0;
    const auto got = all_pages("ListSubscriptions", "SubscriptionArn", {}, &pages);
    BOOST_TEST(pages == 2U);
    BOOST_TEST((std::set<std::string>(got.begin(), got.end()) ==
                std::set<std::string>(subs.begin(), subs.end())));

    const auto arn = create("s-3");  // exists: the same ARN back
    const auto mine = all_pages("ListSubscriptionsByTopic", "SubscriptionArn", {{"TopicArn", arn}});
    BOOST_TEST(mine.size() == 10U);

    // Unsubscribe and the attribute calls find the subscription's group
    // from its ARN.
    BOOST_TEST(call("GetSubscriptionAttributes", {{"SubscriptionArn", mine.front()}})._status ==
               200U);
    BOOST_TEST(call("Unsubscribe", {{"SubscriptionArn", mine.front()}})._status == 200U);
    BOOST_TEST(
        all_pages("ListSubscriptionsByTopic", "SubscriptionArn", {{"TopicArn", arn}}).size() == 9U);
}

BOOST_FIXTURE_TEST_CASE(a_worker_over_every_group_delivers_each_topics_messages, fixture) {
    std::vector<std::string> arns;
    for (int i = 0; i < 9; ++i) {
        arns.push_back(create("d-" + std::to_string(i)));
        subscribe(arns.back(), k_queue + "-" + std::to_string(i));
    }
    for (std::size_t i = 0; i < arns.size(); ++i) {
        const auto r =
            call("Publish", {{"TopicArn", arns[i]}, {"Message", "m" + std::to_string(i)}});
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
    }
    sns::delivery_worker w{grouped, targets, config()};
    const auto stats = w.run_once();
    BOOST_TEST(stats._delivered == arns.size());
    std::set<std::string> bodies;
    for (const auto& d : delivered) {
        bodies.insert(d._queue_arn.substr(k_queue.size()) + "=" + d._body);
    }
    for (std::size_t i = 0; i < arns.size(); ++i) {
        BOOST_TEST(bodies.contains("-" + std::to_string(i) + "=m" + std::to_string(i)));
    }
    // The cursors moved in each topic's own group.
    for (const auto& arn : arns) {
        const auto name = arn.substr(arn.rfind(':') + 1);
        const auto t = grouped.find_topic(k_account, name);
        const auto s = grouped.subscriptions_of(t->_id).front();
        BOOST_TEST(stores[groups.group_of_id(t->_id)]->machine().cursor(s._id, 0) == 1U);
        BOOST_TEST(w.run_once()._delivered == 0U);
    }
}

BOOST_FIXTURE_TEST_CASE(a_topic_made_again_returns_to_its_group_with_a_new_id, fixture) {
    const auto arn = create("again");
    const auto first = grouped.find_topic(k_account, "again")->_id;
    BOOST_TEST(call("DeleteTopic", {{"TopicArn", arn}})._status == 200U);
    BOOST_TEST(!grouped.find_topic(k_account, "again").has_value());
    create("again");
    const auto second = grouped.find_topic(k_account, "again")->_id;
    BOOST_TEST(second != first);
    BOOST_TEST(second % k_groups == first % k_groups);
}

BOOST_FIXTURE_TEST_CASE(the_signing_keys_live_in_the_home_group, fixture) {
    sns::add_signing_key_command c;
    c._key._id = "k1";
    c._key._sealed = {std::byte{1}, std::byte{2}};
    const auto r = grouped.submit(c);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(stores[sns::k_home_topic_group]->machine().signing_keys()._keys.size() == 1U);
    for (std::uint32_t g = 1; g < k_groups; ++g) {
        BOOST_TEST(stores[g]->machine().signing_keys()._keys.empty());
    }
    BOOST_TEST(grouped.signing_keys()._keys.size() == 1U);
}

BOOST_AUTO_TEST_SUITE_END()
