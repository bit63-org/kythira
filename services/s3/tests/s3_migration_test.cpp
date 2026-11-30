// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file s3_migration_test.cpp
/// @brief The live migration admin calls (`s3_migration.hpp`;
///        .kiro/specs/s3-compatible-storage/ task 19, Requirements
///        16.2-16.3).
///
/// The request bodies parse and refuse with reasons; the placement switch
/// sets a new map against the epoch through the in-process metadata layer,
/// and refuses a second one while a move is under way and a map naming a
/// blob node this node cannot reach; evacuation is answered only where the
/// index runs on Raft.

#define BOOST_TEST_MODULE s3_migration_test
#include <boost/test/unit_test.hpp>

#include <kythira/s3/s3_metadata.hpp>
#include <kythira/s3/s3_migration.hpp>
#include <kythira/s3/s3_roles.hpp>

#include <boost/json.hpp>

#include <optional>
#include <string>
#include <utility>

namespace {

using namespace kythira::s3;

auto json(const std::string& text) -> boost::json::object {
    return boost::json::parse(text).as_object();
}

auto evacuation_error(std::string_view body) -> std::string {
    std::string why;
    const auto r = parse_evacuation(body, why);
    return r ? std::string{} : why;
}

auto placement_error(std::string_view body) -> std::string {
    std::string why;
    const auto r = parse_placement_request(body, why);
    return r ? std::string{} : why;
}

constexpr std::string_view pool_body =
    R"({"rule":"pool","pool":"b1@r1,b2@r2,b3@r3:2","copies":3,"write_quorum":2})";

}  // namespace

BOOST_AUTO_TEST_CASE(evacuation_requests_parse_and_round_trip) {
    std::string why;
    const auto r = parse_evacuation(
        R"({"node":3,"targets":[{"id":"4","raft":"10.0.0.4:7400","internal":"https://10.0.0.4:9443"},{"id":5}],"replicas":3})",
        why);
    BOOST_REQUIRE_MESSAGE(r.has_value(), why);
    BOOST_TEST(r->node == "3");
    BOOST_REQUIRE(r->targets.size() == 2U);
    BOOST_TEST(r->targets[0].raft == "10.0.0.4:7400");
    BOOST_TEST(r->targets[0].internal == "https://10.0.0.4:9443");
    BOOST_TEST(r->targets[1].id == "5");
    BOOST_TEST(r->targets[1].raft.empty());
    BOOST_TEST(r->replicas == 3U);
    BOOST_TEST(r->fan_out);

    auto again = parse_evacuation(encode_evacuation(*r), why);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST((*again == *r));
    auto quiet = *r;
    quiet.fan_out = false;
    BOOST_TEST(!parse_evacuation(encode_evacuation(quiet), why)->fan_out);
}

BOOST_AUTO_TEST_CASE(bad_evacuation_requests_say_why) {
    BOOST_TEST(evacuation_error("nope").find("JSON object") != std::string::npos);
    BOOST_TEST(evacuation_error(R"({"targets":[{"id":"4"}]})").find("\"node\"") !=
               std::string::npos);
    BOOST_TEST(evacuation_error(R"({"node":"3","targets":[]})").find("\"targets\"") !=
               std::string::npos);
    BOOST_TEST(evacuation_error(R"({"node":"3","targets":[{"id":"3"}]})").find("own target") !=
               std::string::npos);
    BOOST_TEST(evacuation_error(R"({"node":"3","targets":[{"id":"4","internal":"http://x"}]})")
                   .find("https://") != std::string::npos);
    BOOST_TEST(
        evacuation_error(R"({"node":"3","targets":[{"id":"4","raft":7}]})").find("strings") !=
        std::string::npos);
    BOOST_TEST(
        evacuation_error(R"({"node":"3","targets":[{"id":"4"}],"replicas":12})").find("0 to 9") !=
        std::string::npos);
    BOOST_TEST(evacuation_error(R"({"node":"3","targets":[{"id":"4"}],"fan_out":"yes"})")
                   .find("fan_out") != std::string::npos);
    BOOST_TEST(evacuation_error(R"({"node":-1,"targets":[{"id":"4"}]})").find("\"node\"") !=
               std::string::npos);
}

BOOST_AUTO_TEST_CASE(placement_requests_parse_and_check_the_map) {
    std::string why;
    auto r = parse_placement_request(pool_body, why);
    BOOST_REQUIRE_MESSAGE(r.has_value(), why);
    BOOST_TEST((r->map.rule == placement_rule::rendezvous));
    BOOST_REQUIRE(r->map.nodes.size() == 3U);
    BOOST_TEST(r->map.nodes[2].weight == 2U);
    BOOST_TEST(!r->epoch.has_value());

    r = parse_placement_request(R"({"rule":"co_located","epoch":4})", why);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((r->map.rule == placement_rule::co_located));
    BOOST_TEST(r->epoch.value_or(0) == 4U);

    BOOST_TEST(placement_error(R"({"rule":"ring"})").find("\"pool\" or \"co_located\"") !=
               std::string::npos);
    BOOST_TEST(placement_error(R"({"rule":"co_located","copies":2})").find("takes no") !=
               std::string::npos);
    BOOST_TEST(placement_error(R"({"rule":"pool","pool":"b1@r1,b2@r2"})")
                   .find("fewer blob nodes than copies") != std::string::npos);
    BOOST_TEST(placement_error(R"({"rule":"pool","pool":"b1,b2@r2,b3@r3"})").find("id@group") !=
               std::string::npos);
    BOOST_TEST(placement_error(R"({"rule":"pool","pool":"b1@r1,b2@r2,b3@r3","copies":0})")
                   .find("1 to 16") != std::string::npos);
    BOOST_TEST(placement_error(R"({"rule":"pool","pool":"b1@r1,b2@r2,b3@r3","write_quorum":4})")
                   .find("write quorum") != std::string::npos);
    BOOST_TEST(placement_error(R"({"rule":"co_located","epoch":"1"})").find("epoch") !=
               std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_placement_switch_sets_a_map_against_the_epoch) {
    local_metadata meta;
    std::optional<std::string> unreachable;
    admin_server<local_metadata> admin(
        meta, {}, [&](const placement_map&) { return unreachable; }, [] { return 1234U; });
    const auto path = std::string(admin_route_prefix) + "placement";

    auto [status, body] = admin.handle("GET", path, "");
    BOOST_TEST(status == 200U);
    auto o = json(body);
    BOOST_TEST(o["epoch"].to_number<std::uint64_t>() == 0U);
    BOOST_TEST(o["rule"].as_string() == "co_located");
    BOOST_TEST(!o["moving"].as_bool());

    unreachable = "this node cannot reach blob node b3";
    std::tie(status, body) = admin.handle("POST", path, pool_body);
    BOOST_TEST(status == 400U);
    BOOST_TEST(body.find("b3") != std::string::npos);
    unreachable.reset();

    std::tie(status, body) = admin.handle("POST", path, pool_body);
    BOOST_TEST(status == 200U);
    o = json(body);
    BOOST_TEST(o["epoch"].to_number<std::uint64_t>() == 1U);
    BOOST_TEST(o["rule"].as_string() == "pool");
    BOOST_TEST(o["moving"].as_bool());
    BOOST_TEST(o["previous"].as_object()["rule"].as_string() == "co_located");
    BOOST_TEST(o["set_ms"].to_number<std::uint64_t>() == 1234U);
    BOOST_TEST(o["nodes"].as_array().size() == 3U);
    BOOST_TEST(meta.placement().current.epoch == 1U);

    // One move at a time; a stale epoch is refused too.
    std::tie(status, body) = admin.handle("POST", path, R"({"rule":"co_located"})");
    BOOST_TEST(status == 409U);
    index_command fin;
    fin.op = index_command::kind::finish_placement_move;
    fin.change_seq = 1;
    BOOST_REQUIRE(meta.propose(fin).ok());
    std::tie(status, body) = admin.handle("POST", path, R"({"rule":"co_located","epoch":0})");
    BOOST_TEST(status == 409U);
    std::tie(status, body) = admin.handle("POST", path, R"({"rule":"co_located","epoch":1})");
    BOOST_TEST(status == 200U);
    BOOST_TEST(json(body)["epoch"].to_number<std::uint64_t>() == 2U);

    std::tie(status, body) = admin.handle("POST", path, "{");
    BOOST_TEST(status == 400U);
    std::tie(status, body) = admin.handle("DELETE", path, "");
    BOOST_TEST(status == 405U);
    std::tie(status, body) = admin.handle("GET", std::string(admin_route_prefix) + "other", "");
    BOOST_TEST(status == 404U);
}

BOOST_AUTO_TEST_CASE(evacuation_needs_the_index_on_raft) {
    local_metadata meta;
    const auto path = std::string(admin_route_prefix) + "evacuate";
    admin_server<local_metadata> alone(meta);
    BOOST_TEST(alone.handle("POST", path, R"({"node":"1","targets":[{"id":"2"}]})").first == 404U);

    std::optional<evacuation_request> started;
    int cancels = 0;
    evacuation_hooks hooks;
    hooks.start = [&](const evacuation_request& r) {
        started = r;
        return std::pair<unsigned, std::string>{200, "{}"};
    };
    hooks.status = [] { return std::pair<unsigned, std::string>{200, R"({"job":null})"}; };
    hooks.cancel = [&] {
        ++cancels;
        return std::pair<unsigned, std::string>{200, "{}"};
    };
    admin_server<local_metadata> member(meta, hooks);
    BOOST_TEST(member.handle("POST", path, R"({"node":"1"})").first == 400U);
    BOOST_TEST(!started.has_value());
    BOOST_TEST(member.handle("POST", path, R"({"node":"1","targets":[{"id":"2"}]})").first == 200U);
    BOOST_REQUIRE(started.has_value());
    BOOST_TEST(started->targets[0].id == "2");
    BOOST_TEST(member.handle("GET", path, "").second == R"({"job":null})");
    BOOST_TEST(member.handle("GET", path + "/cancel", "").first == 405U);
    BOOST_TEST(member.handle("POST", path + "/cancel", "").first == 200U);
    BOOST_TEST(cancels == 1);
}

BOOST_AUTO_TEST_CASE(only_metadata_identities_reach_the_admin_routes) {
    const auto rules = internal_route_rules();
    bool found = false;
    for (const auto& r : rules) {
        if (r.path_prefix == admin_route_prefix) {
            found = true;
            BOOST_TEST(r.allowed.has(role::data));
            BOOST_TEST(!r.allowed.has(role::gateway));
            BOOST_TEST(!r.allowed.has(role::front_end));
            BOOST_TEST(!r.allowed.has(role::segments));
        }
    }
    BOOST_TEST(found);
}
