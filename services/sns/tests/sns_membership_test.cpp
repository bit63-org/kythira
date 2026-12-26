// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The data role's membership calls (`.kiro/specs/sns-compatible-
// notifications/` task 10, Requirement 11.1): the evacuate and status
// bodies and their refusals, random bytes answered without a throw, the
// routes (the in-place store move's included), the left marker's life, and that a membership call
// is signed over its path and open to data nodes alone.

#define BOOST_TEST_MODULE sns_membership_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_forward.hpp>
#include <kythira/sns/sns_layers.hpp>
#include <kythira/sns/sns_membership.hpp>

#include <raft/host_node_id.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

namespace ms = kythira::sns::membership;
namespace fwd = kythira::sns::forward;

namespace {

auto id(std::string_view text) -> kythira::host_node_id {
    return kythira::parse_host_peer_node_id(text).value();
}

struct temp_dir {
    std::filesystem::path path;
    temp_dir()
        : path(std::filesystem::temp_directory_path() /
               ("sns_membership_test_" + std::to_string(::getpid()) + "_" +
                std::to_string(std::random_device{}()))) {
        std::filesystem::create_directories(path);
    }
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(sns_membership)

BOOST_AUTO_TEST_CASE(an_evacuation_round_trips_and_keeps_its_defaults) {
    const auto r = ms::parse_evacuation(R"({"node":"1","targets":["4",5,"4"]})");
    BOOST_TEST_REQUIRE(static_cast<bool>(r), r.error);
    BOOST_TEST(r->node == id("1"));
    // Duplicates collapse; numbers are ids too.
    BOOST_TEST_REQUIRE(r->targets.size() == 2U);
    BOOST_TEST(r->targets[0] == id("4"));
    BOOST_TEST(r->targets[1] == id("5"));
    BOOST_TEST(r->replicas == 3U);
    BOOST_TEST(r->fan_out);

    auto copy = *r;
    copy.fan_out = false;
    copy.replicas = 5;
    const auto back = ms::parse_evacuation(ms::to_json(copy));
    BOOST_TEST_REQUIRE(static_cast<bool>(back), back.error);
    BOOST_TEST((*back == copy));
}

BOOST_AUTO_TEST_CASE(a_bad_evacuation_is_refused_with_a_reason) {
    const std::vector<std::pair<std::string, std::string>> cases{
        {"[]", "not a JSON object"},
        {"{", "not a JSON object"},
        {R"({"targets":["2"]})", "\"node\" is required"},
        {R"({"node":true,"targets":["2"]})", "a node id must be"},
        {R"({"node":-1,"targets":["2"]})", "a node id must be"},
        {R"({"node":"1"})", "\"targets\" must be"},
        {R"({"node":"1","targets":[]})", "\"targets\" must be"},
        {R"({"node":"1","targets":["1"]})", "cannot be its own target"},
        {R"({"node":"1","targets":["2"],"replicas":0})", "\"replicas\" must be 1 to 15"},
        {R"({"node":"1","targets":["2"],"replicas":16})", "\"replicas\" must be 1 to 15"},
        {R"({"node":"1","targets":["2"],"replicas":"3"})", "\"replicas\" must be 1 to 15"},
        {R"({"node":"1","targets":["2"],"fan_out":1})", "\"fan_out\" must be"},
        {std::string(ms::k_max_body + 1, ' '), "too large"},
    };
    for (const auto& [body, why] : cases) {
        const auto r = ms::parse_evacuation(body);
        BOOST_TEST(!r, body.substr(0, 60));
        BOOST_TEST(r.error.find(why) != std::string::npos,
                   r.error << " for " << body.substr(0, 60));
    }
    std::string many = R"({"node":"1","targets":[)";
    for (std::size_t i = 0; i <= ms::k_max_targets; ++i) {
        many += (i == 0 ? "" : ",") + std::string("\"") + std::to_string(i + 2) + "\"";
    }
    many += "]}";
    BOOST_TEST(!ms::parse_evacuation(many));
}

BOOST_AUTO_TEST_CASE(random_bodies_are_answered_without_a_throw) {
    std::mt19937 rng(20261225);
    const std::string alphabet = R"({}[]":,0123456789 nodetargsplicfu_x-tf)";
    for (int i = 0; i < 4000; ++i) {
        std::string body;
        const auto n = rng() % 80;
        for (std::size_t k = 0; k < n; ++k) {
            body.push_back(i % 2 == 0 ? alphabet[rng() % alphabet.size()]
                                      : static_cast<char>(rng() % 256));
        }
        BOOST_CHECK_NO_THROW(static_cast<void>(ms::parse_evacuation(body)));
        BOOST_CHECK_NO_THROW(static_cast<void>(ms::parse_status(body)));
        const ms::handlers h{
            .evacuate = [](const ms::evacuation_request&) { return ms::answer{}; },
            .status = [] { return ms::answer{}; },
            .cancel = [](bool) { return ms::answer{}; },
            .release = [] { return ms::answer{}; },
        };
        for (const auto path : {ms::k_evacuate_path, ms::k_cancel_path}) {
            BOOST_CHECK_NO_THROW(static_cast<void>(ms::serve(h, path, body)));
        }
    }
}

BOOST_AUTO_TEST_CASE(a_status_round_trips) {
    ms::status s;
    s.self = id("2");
    s.voters = {id("2"), id("3"), id("4")};
    s.learners = {id("5")};
    s.leader = true;
    s.action = "remove_replica";
    s.error = "not yet";
    s.done = true;
    s.job = ms::evacuation_request{
        .node = id("1"), .targets = {id("4")}, .replicas = 3, .fan_out = false};
    const auto back = ms::parse_status(ms::to_json(s));
    BOOST_TEST_REQUIRE(static_cast<bool>(back), back.error);
    BOOST_TEST(back->self == s.self);
    BOOST_TEST((back->voters == s.voters));
    BOOST_TEST((back->learners == s.learners));
    BOOST_TEST(back->leader);
    BOOST_TEST(back->done);
    BOOST_TEST(back->action == s.action);
    BOOST_TEST(back->error == s.error);
    BOOST_TEST_REQUIRE(back->job.has_value());
    BOOST_TEST((*back->job == *s.job));
    // Without a job or a replica.
    const auto bare = ms::parse_status(R"({"node":"3","voters":[],"learners":[]})");
    BOOST_TEST_REQUIRE(static_cast<bool>(bare), bare.error);
    BOOST_TEST(!bare->job.has_value());
    BOOST_TEST(!bare->groups_apart);
    BOOST_TEST(ms::to_json(*bare).find("groups_held") == std::string::npos);
    // Groups placed apart: the groups held and the count come along.
    s.groups_apart = true;
    s.groups_held = {0, 2};
    s.topic_groups = 3;
    const auto apart = ms::parse_status(ms::to_json(s));
    BOOST_TEST_REQUIRE(static_cast<bool>(apart), apart.error);
    BOOST_TEST(apart->groups_apart);
    BOOST_TEST((apart->groups_held == std::vector<std::uint32_t>{0, 2}));
    BOOST_TEST(apart->topic_groups == 3U);
    BOOST_TEST(!ms::parse_status(R"({"node":"3","voters":[]})"));
    BOOST_TEST(!ms::parse_status(R"({"voters":[],"learners":[]})"));
}

BOOST_AUTO_TEST_CASE(the_routes_reach_their_handlers) {
    std::vector<std::string> calls;
    const ms::handlers h{
        .evacuate =
            [&](const ms::evacuation_request& r) {
                calls.push_back("evacuate " + kythira::host_node_id_text(r.node));
                return ms::answer{200, "{}"};
            },
        .status =
            [&] {
                calls.emplace_back("status");
                return ms::answer{200, "{}"};
            },
        .cancel =
            [&](bool spread) {
                calls.push_back(std::string("cancel ") + (spread ? "spread" : "here"));
                return ms::answer{200, "{}"};
            },
        .release =
            [&] {
                calls.emplace_back("release");
                return ms::answer{409, "{}"};
            },
        .store_move =
            [&](const kythira::replica_migration::store_move_request& r) {
                calls.push_back("store " + r._segment_node);
                return ms::answer{202, "{}"};
            },
        .store_status =
            [&] {
                calls.emplace_back("store status");
                return ms::answer{200, "{}"};
            },
    };
    BOOST_TEST(ms::serve(h, ms::k_evacuate_path, R"({"node":"1","targets":["4"]})").status == 200U);
    BOOST_TEST(ms::serve(h, ms::k_evacuate_path, R"({"node":"1"})").status == 400U);
    BOOST_TEST(ms::serve(h, ms::k_status_path, "").status == 200U);
    BOOST_TEST(ms::serve(h, ms::k_cancel_path, "").status == 200U);
    BOOST_TEST(ms::serve(h, ms::k_cancel_path, R"({"fan_out":false})").status == 200U);
    BOOST_TEST(ms::serve(h, ms::k_cancel_path, R"({"fan_out":"no"})").status == 400U);
    BOOST_TEST(ms::serve(h, ms::k_release_path, "{}").status == 409U);
    BOOST_TEST(ms::serve(h, ms::k_store_path, R"({"to":"volume","segment_node":"s1"})").status ==
               202U);
    BOOST_TEST(ms::serve(h, ms::k_store_path, R"({"to":"local","segment_node":"s1"})").status ==
               400U);
    BOOST_TEST(ms::serve(h, ms::k_store_status_path, "{}").status == 200U);
    BOOST_TEST(ms::serve(h, "/_kythira/sns/v1/membership/other", "{}").status == 404U);
    BOOST_TEST(
        (calls == std::vector<std::string>{"evacuate 1", "status", "cancel spread", "cancel here",
                                           "release", "store s1", "store status"}));
}

BOOST_AUTO_TEST_CASE(the_left_marker_goes_from_released_to_left) {
    temp_dir dir;
    BOOST_TEST(!ms::read_marker(dir.path).has_value());
    BOOST_TEST(!ms::holds_replica(dir.path));
    std::filesystem::create_directories(dir.path / "raft" / "1");
    std::filesystem::create_directories(dir.path / "segments" / "s");
    BOOST_TEST(ms::holds_replica(dir.path));
    ms::write_marker(dir.path, ms::k_marker_released);
    BOOST_TEST(ms::read_marker(dir.path).value_or("") == ms::k_marker_released);
    std::ofstream(ms::store_record(dir.path)) << "record\n";
    ms::discard_replica(dir.path);
    BOOST_TEST(!std::filesystem::exists(ms::store_record(dir.path)));
    BOOST_TEST(!ms::holds_replica(dir.path));
    BOOST_TEST(!std::filesystem::exists(dir.path / "segments"));
    BOOST_TEST(ms::read_marker(dir.path).value_or("") == ms::k_marker_left);
}

BOOST_AUTO_TEST_CASE(a_membership_call_is_signed_over_its_path_and_open_to_data_nodes) {
    const std::string body = R"({"node":"1","targets":["4"]})";
    const auto evacuate = fwd::signed_text(ms::k_evacuate_path, body);
    BOOST_TEST(evacuate == std::string(ms::k_evacuate_path) + "\n" + body);
    // A signature for one route is no good on another.
    const auto now = std::chrono::system_clock::now();
    const auto header = fwd::sign("secret-secret-secret", evacuate, now);
    BOOST_TEST(fwd::verify("secret-secret-secret", header, evacuate, now));
    BOOST_TEST(!fwd::verify("secret-secret-secret", header,
                            fwd::signed_text(ms::k_cancel_path, body), now));
    // Other internal routes still sign the body alone.
    BOOST_TEST(fwd::signed_text(fwd::k_propose_path, body) == body);

    const auto routes = kythira::sns::internal_routes();
    const auto it = std::find_if(routes.begin(), routes.end(), [](const auto& r) {
        return r.path_prefix == fwd::k_membership_prefix;
    });
    BOOST_TEST_REQUIRE((it != routes.end()));
    BOOST_TEST(it->allowed.has(kythira::layers::role::data));
    BOOST_TEST(!it->allowed.has(kythira::layers::role::front_end));
    BOOST_TEST(!it->allowed.has(kythira::layers::role::delivery));
    BOOST_TEST(ms::is_membership_path(ms::k_release_path));
    BOOST_TEST(!ms::is_membership_path(fwd::k_volume_path));
}

BOOST_AUTO_TEST_SUITE_END()
