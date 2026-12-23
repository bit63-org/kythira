// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Unit tests for redis_cluster_member_record.hpp and the engine's
/// snapshot and takeover (redis-migration-tooling task 13).

#define BOOST_TEST_MODULE redis_cluster_member_record_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster_member_record.hpp>
#include <kythira/redis/redis_migration_job.hpp>

#include <set>
#include <string>

using namespace kythira;

namespace {

auto id(char c) -> redis_bus_node_id {
    return redis_bus_id(std::string(40, c));
}

auto options() -> std::map<std::string, std::string> {
    return {{"node-id", std::string(40, 'e')},
            {"shard-id", std::string(40, 'f')},
            {"name", "kythira-1"},
            {"member", "1"},
            {"node-timeout", "15000"},
            {"dialect", "valkey 9.0"},
            {"seed", "10.0.0.1:7000@17000"}};
}

auto decode(const std::string& f) -> redis_bus_message {
    auto m = redis_bus_decode(f);
    BOOST_REQUIRE_MESSAGE(m.has_value(), (m ? "" : m.error()._what));
    return *m;
}

}  // namespace

BOOST_AUTO_TEST_CASE(slot_ranges_round_trip_and_bad_ones_are_refused) {
    redis_bus_slot_bitmap s{};
    for (std::uint16_t i = 0; i <= 5460; ++i) {
        redis_bus_set_slot(s, i, true);
    }
    redis_bus_set_slot(s, 7000, true);
    redis_bus_set_slot(s, 16383, true);
    BOOST_TEST(redis_member_slots_text(s) == "0-5460,7000,16383");
    BOOST_TEST((redis_member_slots_parse("0-5460,7000,16383") == s));
    BOOST_TEST(redis_member_slots_text(redis_bus_slot_bitmap{}).empty());
    BOOST_TEST((redis_member_slots_parse("") == redis_bus_slot_bitmap{}));
    for (const auto* bad : {"16384", "5-3", "x", "1,", "-1", "1-"}) {
        BOOST_TEST(!redis_member_slots_parse(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(peers_and_dialects_round_trip) {
    const std::vector<redis_member_peer> peers{{id('a'), "10.0.0.1", 7000, 17000},
                                               {id('b'), "fd00::2", 7001, 17001}};
    const auto text = redis_member_peers_text(peers);
    BOOST_TEST(text == std::string(40, 'a') + " 10.0.0.1:7000@17000," + std::string(40, 'b') +
                           " fd00::2:7001@17001");
    BOOST_TEST((redis_member_peers_parse(text) == peers));
    BOOST_TEST(!redis_member_peers_parse("abc 1.2.3.4:1@2").has_value());
    BOOST_TEST(!redis_member_peers_parse(std::string(40, 'a') + " 1.2.3.4:1").has_value());
    for (const auto* d : {"redis 7.2", "redis 8.4", "valkey 9.0"}) {
        auto parsed = redis_member_dialect_parse(d);
        BOOST_REQUIRE(parsed.has_value());
        BOOST_TEST(redis_member_dialect_text(*parsed) == d);
    }
    BOOST_TEST(!redis_member_dialect_parse("keydb 6.3").has_value());
    BOOST_TEST(!redis_member_dialect_parse("redis 7").has_value());
}

BOOST_AUTO_TEST_CASE(a_record_gives_the_config_at_the_holders_address) {
    auto c = redis_member_config_of(options(), "10.0.0.9", 6379, 16379);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(redis_bus_id_text(c->_id) == std::string(40, 'e'));
    BOOST_TEST(c->_name == "kythira-1");
    BOOST_TEST(c->_node_timeout_ms == 15000U);
    BOOST_TEST(c->_dialect.reads_client_addresses());
    BOOST_TEST(c->_bus_port == 16379);
    auto o = options();
    o.erase("dialect");
    BOOST_TEST(!redis_member_config_of(o, "", 1, 2).has_value());
    o = options();
    o["node-id"] = "zz";
    BOOST_TEST(!redis_member_config_of(o, "", 1, 2).has_value());
}

BOOST_AUTO_TEST_CASE(snapshots_round_trip_and_votes_never_go_back) {
    auto o = options();
    auto empty = redis_member_snapshot_of(o);
    BOOST_REQUIRE(empty.has_value());
    BOOST_TEST((*empty == redis_member_snapshot{}));
    redis_member_snapshot s;
    s._current_epoch = 9;
    s._config_epoch = 8;
    s._last_vote_epoch = 7;
    redis_bus_set_slot(s._slots, 42, true);
    s._peers = {{id('a'), "10.0.0.1", 7000, 17000}};
    redis_member_record_snapshot(o, s);
    auto back = redis_member_snapshot_of(o);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == s));

    BOOST_TEST(!redis_member_record_vote(o, 7));  // already voted in 7
    BOOST_TEST(redis_member_record_vote(o, 10));
    BOOST_TEST(!redis_member_record_vote(o, 10));
    // A snapshot taken before the vote does not undo it.
    redis_member_record_snapshot(o, s);
    BOOST_TEST(o["last-vote-epoch"] == "10");
    o["config-epoch"] = "x";
    BOOST_TEST(!redis_member_snapshot_of(o).has_value());
}

BOOST_AUTO_TEST_CASE(leases_are_a_third_of_the_node_timeout_within_bounds) {
    BOOST_TEST(redis_member_lease_ms(15000) == 5000U);
    BOOST_TEST(redis_member_lease_ms(900) == 1000U);
    BOOST_TEST(redis_member_lease_ms(60000) == 10000U);
}

BOOST_AUTO_TEST_CASE(random_ids_are_valid_and_differ) {
    std::mt19937_64 rng(7);
    std::set<std::string> seen;
    for (int i = 0; i < 100; ++i) {
        const auto x = redis_member_random_id(rng);
        BOOST_TEST(redis_bus_id_valid(x));
        seen.insert(redis_bus_id_text(x));
    }
    BOOST_TEST(seen.size() == 100U);
}

BOOST_AUTO_TEST_CASE(cluster_nodes_lines_are_read) {
    const std::string text =
        std::string(40, 'a') +
        " 10.0.0.1:7000@17000,node-0 myself,master - 0 0 1 connected 0-5460 [5461->-" +
        std::string(40, 'b') + "]\n" + std::string(40, 'b') +
        " 10.0.0.2:7001@17001 master - 0 1766000000000 2 connected 5461-10922\r\n" +
        std::string(40, 'c') + " 10.0.0.3:7002@17002 slave,fail " + std::string(40, 'a') +
        " 0 0 1 disconnected\n";
    auto nodes = redis_parse_cluster_nodes(text);
    BOOST_REQUIRE_MESSAGE(nodes.has_value(), (nodes ? "" : nodes.error()));
    BOOST_REQUIRE_EQUAL(nodes->size(), 3U);
    const auto& a = (*nodes)[0];
    BOOST_TEST(a._hostname == "node-0");
    BOOST_TEST(a.has("myself"));
    BOOST_TEST(a._bus_port == 17000);
    BOOST_TEST(redis_member_slots_text(a._slots) == "0-5460");
    BOOST_TEST((*nodes)[1]._config_epoch == 2U);
    BOOST_TEST((*nodes)[2].has("fail"));
    BOOST_TEST(!(*nodes)[2]._connected);
    BOOST_TEST((*nodes)[2]._primary == std::string(40, 'a'));
    BOOST_TEST(!redis_parse_cluster_nodes("garbage line").has_value());
}

BOOST_AUTO_TEST_CASE(cluster_nodes_lines_carry_the_slots_a_node_imports) {
    const std::string text = std::string(40, 'b') +
                             " 10.0.0.2:7001@17001 myself,master - 0 0 2 connected 0-15 [16-<-" +
                             std::string(40, 'e') + "] [17-<-" + std::string(40, 'e') +
                             "] [5461->-" + std::string(40, 'a') + "]\n";
    auto nodes = redis_parse_cluster_nodes(text);
    BOOST_REQUIRE_MESSAGE(nodes.has_value(), (nodes ? "" : nodes.error()));
    BOOST_REQUIRE_EQUAL(nodes->size(), 1U);
    BOOST_TEST(redis_member_slots_text((*nodes)[0]._slots) == "0-15");
    BOOST_TEST(redis_member_slots_text((*nodes)[0]._importing) == "16-17");
}

namespace {

auto slot_set(std::string_view text) -> redis_bus_slot_bitmap {
    auto s = redis_member_slots_parse(text);
    BOOST_REQUIRE(s.has_value());
    return *s;
}

}  // namespace

// Regression: a holder killed mid-export finished steps after its last
// record write; the gateway that took over restored a member that still
// owned them and, routing only the first step as migrating, created a
// key the Redis node had already taken (one lost INCR, one key left in
// Kythira after EXPORT, cluster_member_chaos_test on Podman).
BOOST_AUTO_TEST_CASE(a_takeover_gives_up_the_slots_the_target_already_owns) {
    redis_cluster_nodes_line target;
    target._slots = slot_set("0-47");       // three steps of 16 finished
    target._importing = slot_set("48-63");  // the fourth under way
    const auto plan =
        redis_member_takeover_plan_of(slot_set("0-5460"), slot_set("0-16383"), 16, target);
    BOOST_TEST(redis_member_slots_text(plan._release) == "0-47");
    BOOST_TEST(redis_member_slots_text(plan._ask) == "48-63");
}

BOOST_AUTO_TEST_CASE(a_takeover_routes_the_first_step_as_migrating_when_the_target_imports_none) {
    const redis_cluster_nodes_line target;
    const auto plan =
        redis_member_takeover_plan_of(slot_set("100-200"), slot_set("0-16383"), 16, target);
    BOOST_TEST(plan._release.empty());
    BOOST_TEST(redis_member_slots_text(plan._ask) == "100-115");
}

BOOST_AUTO_TEST_CASE(a_takeover_without_the_target_routes_every_slot_left_as_migrating) {
    const auto plan =
        redis_member_takeover_plan_of(slot_set("0-99"), slot_set("50-16383"), 16, std::nullopt);
    BOOST_TEST(plan._release.empty());
    BOOST_TEST(redis_member_slots_text(plan._ask) == "50-99");
}

BOOST_AUTO_TEST_CASE(a_new_holder_restores_the_member_and_pings_its_peers) {
    auto c = redis_member_config_of(options(), "10.0.0.9", 6379, 16379);
    BOOST_REQUIRE(c.has_value());
    redis_cluster_member first(*c);
    (void)first.on_message(
        [] {
            redis_bus_message m;
            m._type = static_cast<std::uint16_t>(redis_bus_type::meet);
            m._header._sender = id('a');
            m._header._port = 7000;
            m._header._bus_port = 17000;
            m._header._ip = "10.0.0.1";
            m._header._flags = redis_bus_node_flag::primary;
            m._header._current_epoch = 5;
            m._payload = redis_bus_ping{};
            return m;
        }(),
        std::nullopt, "10.0.0.1", 1000);
    const auto e = first.claim_slots({42});
    const auto snap = first.snapshot();
    BOOST_TEST(snap._current_epoch == e);
    BOOST_REQUIRE_EQUAL(snap._peers.size(), 1U);
    BOOST_TEST(snap._peers[0]._bus_port == 17000);

    auto moved = redis_member_config_of(options(), "10.0.0.10", 6380, 16380);
    redis_cluster_member second(*moved);
    second.restore(snap, 5000);
    BOOST_TEST(second.config_epoch() == e);
    BOOST_TEST(redis_bus_slot_owned(second.slots(), 42));
    BOOST_TEST(second.node(id('a')) != nullptr);
    // A known node: the first frame is a PING from the new address, never
    // a MEET, and it claims the slot under the same epoch.
    auto up = second.on_link_up(id('a'), 5000);
    BOOST_REQUIRE_EQUAL(up._send.size(), 1U);
    const auto ping = decode(up._send[0].second);
    BOOST_TEST((ping.type() == redis_bus_type::ping));
    BOOST_TEST(ping._header._port == 6380);
    BOOST_TEST(ping._header._bus_port == 16380);
    BOOST_TEST(ping._header._config_epoch == e);
    BOOST_TEST(redis_bus_slot_owned(ping._header._slots, 42));
    // Nobody is PFAIL right after the takeover.
    auto t = second.tick(5100);
    BOOST_TEST(!second.node(id('a'))->is(redis_bus_node_flag::pfail));
    (void)t;
}

BOOST_AUTO_TEST_CASE(member_jobs_round_trip_and_later_kinds_are_refused) {
    redis_migration_job j;
    j._id = "cluster-member-1-eeeeeeeeeeee";
    j._kind = redis_migration_kind::cluster_member;
    j._source = "10.0.0.1:7000";
    j._options = options();
    BOOST_TEST(redis_migration_kind_name(j._kind) == "cluster-member");
    auto bytes = encode_redis_migration_job(j);
    BOOST_TEST((decode_redis_migration_job(bytes) == j));
    bytes[1 + 8 + j._id.size()] = 9;  // the kind byte, after the version and the id
    BOOST_CHECK_THROW((void)decode_redis_migration_job(bytes), redis_migration_decode_error);
}

BOOST_AUTO_TEST_CASE(a_refused_slot_leaves_the_record_and_can_be_asked_for_again) {
    redis_member_import_state st;
    redis_member_snapshot snap;
    redis_bus_set_slot(snap._slots, 5, true);  // imported already
    auto o = options();
    o["import"] = "1-5";
    o["export"] = "5";
    o["export-to"] = std::string(40, 'a');
    redis_bus_set_slot(st._refused, 2, true);
    redis_bus_set_slot(st._export_refused, 5, true);

    record_imports(o, snap, st);
    BOOST_TEST(o["import"] == "1,3-4");
    BOOST_TEST(!o.contains("export"));
    BOOST_TEST(st._options.at("import") == "1,3-4");
    BOOST_TEST(!redis_bus_slot_owned(st._refused, 2));
    BOOST_TEST(!redis_bus_slot_owned(st._export_refused, 5));

    // The operator fixes the cause and asks again: the slots stay.
    o["import"] = "1-4";
    o["export"] = "5";
    record_imports(o, snap, st);
    BOOST_TEST(o["import"] == "1-4");
    BOOST_TEST(o["export"] == "5");
    BOOST_TEST(st._options.at("import") == "1-4");
    BOOST_TEST(st._options.at("export") == "5");
}
