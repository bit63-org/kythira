// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_cluster_member_unit_test.cpp
/// @brief A Kythira member's bus rules, driven frame by frame
///        (.kiro/specs/redis-migration-tooling/ task 13; Requirements 15.1,
///        15.3): joining by `MEET` and gossip, `PONG` replies, slot claims
///        by config epoch and `UPDATE`, `PFAIL` and `FAIL` by failure
///        reports, clearing `FAIL`, failover votes with their guard, epoch
///        collisions, `FORGET`, and what the member says about itself.

#define BOOST_TEST_MODULE redis_cluster_member_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster_member.hpp>

#include <string>
#include <vector>

using namespace kythira;

namespace {

constexpr std::uint64_t k_timeout = 2000;
constexpr std::uint64_t k_t0 = 1'766'000'000'000ULL;

auto id(char c) -> redis_bus_node_id {
    return redis_bus_id(std::string(40, c));
}

const auto k_me = id('e');
const auto k_a = id('a');  // primary, slots 0-5460
const auto k_b = id('b');  // primary, slots 5461-10922
const auto k_c = id('c');  // primary, slots 10923-16383
const auto k_r = id('1');  // replica of a

auto member() -> redis_cluster_member {
    redis_member_config c;
    c._id = k_me;
    c._ip = "10.0.0.9";
    c._port = 7100;
    c._bus_port = 17100;
    c._name = "kythira-1";
    c._shard_id = id('f');
    c._node_timeout_ms = k_timeout;
    return redis_cluster_member(c);
}

auto range(std::uint16_t from, std::uint16_t to) -> redis_bus_slot_bitmap {
    redis_bus_slot_bitmap s{};
    for (std::uint32_t i = from; i <= to; ++i) {
        redis_bus_set_slot(s, static_cast<std::uint16_t>(i), true);
    }
    return s;
}

struct fake_node {
    redis_bus_node_id _id;
    std::uint16_t _port;
    redis_bus_slot_bitmap _slots{};
    std::uint64_t _epoch = 1;
    redis_bus_node_id _replica_of{};
};

auto node_a() -> fake_node {
    return {k_a, 7000, range(0, 5460), 1, {}};
}
auto node_b() -> fake_node {
    return {k_b, 7001, range(5461, 10922), 2, {}};
}
auto node_c() -> fake_node {
    return {k_c, 7002, range(10923, 16383), 3, {}};
}
auto node_r() -> fake_node {
    return {k_r, 7003, {}, 1, k_a};
}

auto header_of(const fake_node& n, std::uint64_t current_epoch = 3) -> redis_bus_header {
    redis_bus_header h;
    h._port = n._port;
    h._bus_port = static_cast<std::uint16_t>(n._port + 10000);
    h._sender = n._id;
    h._current_epoch = current_epoch;
    h._config_epoch = n._epoch;
    h._slots = n._slots;
    h._replica_of = n._replica_of;
    h._ip = "10.0.0.1";
    h._flags = (n._replica_of == redis_bus_node_id{} ? redis_bus_node_flag::primary
                                                     : redis_bus_node_flag::replica) |
               redis_bus_node_flag::myself;
    h._message_flags[0] = redis_bus_message_flag::ext_data;
    return h;
}

auto gossip_of(const fake_node& n, std::uint16_t flags = 0) -> redis_bus_gossip {
    redis_bus_gossip g;
    g._node = n._id;
    g._ip = "10.0.0.1";
    g._port = n._port;
    g._bus_port = static_cast<std::uint16_t>(n._port + 10000);
    g._flags = static_cast<std::uint16_t>((n._replica_of == redis_bus_node_id{}
                                               ? redis_bus_node_flag::primary
                                               : redis_bus_node_flag::replica) |
                                          flags);
    g._pong_received = static_cast<std::uint32_t>(k_t0 / 1000);
    return g;
}

auto msg(redis_bus_type t, const fake_node& from, redis_bus_payload p, std::uint64_t ce = 3)
    -> redis_bus_message {
    redis_bus_message m;
    m._type = static_cast<std::uint16_t>(t);
    m._header = header_of(from, ce);
    m._payload = std::move(p);
    return m;
}

auto ping_from(const fake_node& from, std::vector<redis_bus_gossip> gossip = {},
               redis_bus_type t = redis_bus_type::ping) -> redis_bus_message {
    redis_bus_ping p;
    p._gossip = std::move(gossip);
    return msg(t, from, p);
}

auto decode(const std::string& f) -> redis_bus_message {
    auto m = redis_bus_decode(f);
    BOOST_REQUIRE_MESSAGE(m.has_value(), (m ? "" : m.error()._what));
    return *m;
}

/// A member that knows a, b, c and r, all answering.
auto joined() -> redis_cluster_member {
    auto m = member();
    for (const auto& n : {node_a(), node_b(), node_c(), node_r()}) {
        (void)m.on_message(ping_from(n, {}, redis_bus_type::meet), std::nullopt, "10.0.0.1", k_t0);
        (void)m.on_link_up(n._id, k_t0);
        (void)m.on_message(ping_from(n, {}, redis_bus_type::pong), n._id, "10.0.0.1", k_t0);
    }
    return m;
}

auto sends_of(const redis_member_actions& a, redis_bus_type t) -> std::vector<redis_bus_node_id> {
    std::vector<redis_bus_node_id> out;
    for (const auto& [to, f] : a._send) {
        if (decode(f).type() == t) {
            out.push_back(to);
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_meet_is_answered_and_the_sender_joins_the_view) {
    auto m = member();
    auto a =
        m.on_message(ping_from(node_a(), {}, redis_bus_type::meet), std::nullopt, "10.0.0.1", k_t0);
    BOOST_REQUIRE_EQUAL(a._reply.size(), 1U);
    const auto pong = decode(a._reply[0]);
    BOOST_TEST((pong.type() == redis_bus_type::pong));
    BOOST_TEST(redis_bus_id_text(pong._header._sender) == redis_bus_id_text(k_me));
    BOOST_TEST(pong._header._port == 7100);
    BOOST_TEST(pong._header._bus_port == 17100);
    BOOST_TEST(pong._header._ip == "10.0.0.9");
    BOOST_TEST(pong._header._flags == (redis_bus_node_flag::primary | redis_bus_node_flag::myself));
    // The member names itself kythira-<n> and gives its shard id.
    const auto& p = std::get<redis_bus_ping>(pong._payload);
    BOOST_TEST(std::get<redis_bus_ext_hostname>(p._extensions.at(0))._name == "kythira-1");
    BOOST_TEST(std::get<redis_bus_ext_human_nodename>(p._extensions.at(1))._name == "kythira-1");
    BOOST_TEST(redis_bus_id_text(std::get<redis_bus_ext_shard_id>(p._extensions.at(2))._shard) ==
               std::string(40, 'f'));
    const auto* n = m.node(k_a);
    BOOST_REQUIRE(n != nullptr);
    BOOST_TEST(n->is_primary());
    BOOST_TEST(n->_port == 7000);
    BOOST_TEST(n->_bus_port == 17000);
    BOOST_TEST(n->slot_count() == 5461U);
    BOOST_TEST(redis_bus_id_text(m.slot_owner(0)) == redis_bus_id_text(k_a));
    BOOST_TEST(m.slot_owner(6000) == redis_bus_node_id{});
    // And the member dials it back.
    BOOST_TEST(m.wanted_links().size() == 1U);
}

BOOST_AUTO_TEST_CASE(unknown_senders_are_answered_but_not_added) {
    auto m = member();
    auto a = m.on_message(ping_from(node_a()), std::nullopt, "10.0.0.1", k_t0);
    BOOST_TEST(a._reply.size() == 1U);
    BOOST_TEST(m.nodes().empty());
}

BOOST_AUTO_TEST_CASE(meeting_a_seed_learns_its_name_from_the_pong) {
    auto m = member();
    const auto hs = m.meet("10.0.0.1", 7000, 17000, k_t0);
    auto up = m.on_link_up(hs, k_t0);
    BOOST_REQUIRE_EQUAL(up._send.size(), 1U);
    BOOST_TEST((decode(up._send[0].second).type() == redis_bus_type::meet));
    auto a = m.on_message(ping_from(node_a(), {gossip_of(node_b())}, redis_bus_type::pong), hs,
                          "10.0.0.1", k_t0 + 5);
    BOOST_TEST(m.node(hs) == nullptr);
    BOOST_REQUIRE(m.node(k_a) != nullptr);
    BOOST_TEST(!m.node(k_a)->is(redis_bus_node_flag::handshake));
    BOOST_TEST(a._reset.size() == 1U);  // the link was under the handshake name
    // b is known from gossip only: a handshake entry to dial.
    std::size_t handshakes = 0;
    for (const auto& [nid, n] : m.nodes()) {
        handshakes += n.is(redis_bus_node_flag::handshake) ? 1U : 0U;
    }
    BOOST_TEST(handshakes == 1U);
    BOOST_TEST(m.wanted_links().size() == 2U);
}

BOOST_AUTO_TEST_CASE(handshakes_that_never_answer_expire) {
    auto m = member();
    (void)m.meet("10.0.0.1", 7000, 17000, k_t0);
    (void)m.tick(k_t0 + 500);
    BOOST_TEST(m.nodes().size() == 1U);
    auto a = m.tick(k_t0 + k_timeout + 10);
    BOOST_TEST(m.nodes().empty());
    BOOST_TEST(a._reset.size() == 1U);
}

BOOST_AUTO_TEST_CASE(pings_go_out_and_silence_becomes_pfail) {
    auto m = joined();
    BOOST_TEST(m.nodes().size() == 4U);
    auto a = m.tick(k_t0 + 1000);
    BOOST_TEST(sends_of(a, redis_bus_type::ping).size() == 1U);  // the random ping
    // Past half the timeout every node is pinged.
    a = m.tick(k_t0 + k_timeout / 2 + 1);
    BOOST_TEST(sends_of(a, redis_bus_type::ping).size() >= 3U);
    // Nobody answers: PFAIL after the timeout.
    a = m.tick(k_t0 + k_timeout / 2 + k_timeout + 10);
    for (const auto& [nid, n] : m.nodes()) {
        BOOST_TEST(n.is(redis_bus_node_flag::pfail));
    }
    // A PONG clears it.
    (void)m.on_message(ping_from(node_a(), {}, redis_bus_type::pong), k_a, "10.0.0.1",
                       k_t0 + 4 * k_timeout);
    BOOST_TEST(!m.node(k_a)->is(redis_bus_node_flag::pfail));
}

BOOST_AUTO_TEST_CASE(pings_gossip_and_pfail_nodes_are_always_named) {
    auto m = joined();
    auto f = decode(m.ping_frame(redis_bus_type::ping, m.node(k_a)));
    auto& p = std::get<redis_bus_ping>(f._payload);
    BOOST_TEST(p._gossip.size() == 3U);  // max(3, nodes/10), never the receiver
    for (const auto& g : p._gossip) {
        BOOST_TEST(g._node != k_a);
        BOOST_TEST(g._node != k_me);
    }
}

BOOST_AUTO_TEST_CASE(failure_reports_from_a_majority_mark_fail_and_broadcast) {
    auto m = joined();
    // c stops answering this member.
    (void)m.tick(k_t0 + k_timeout / 2 + 1);
    (void)m.tick(k_t0 + k_timeout / 2 + k_timeout + 10);
    for (const auto& n : {node_a(), node_b(), node_r()}) {
        (void)m.on_message(ping_from(n, {}, redis_bus_type::pong), n._id, "10.0.0.1",
                           k_t0 + 2 * k_timeout);
    }
    BOOST_REQUIRE(m.node(k_c)->is(redis_bus_node_flag::pfail));
    const auto now = k_t0 + 2 * k_timeout + 10;
    // The member has no slots: voters are a, b, c; quorum 2. Its own view
    // counts, so one primary's report is enough...
    auto a = m.on_message(ping_from(node_a(), {gossip_of(node_c(), redis_bus_node_flag::pfail)}),
                          std::nullopt, "10.0.0.1", now);
    BOOST_TEST(m.node(k_c)->is(redis_bus_node_flag::fail));
    BOOST_TEST(!m.node(k_c)->is(redis_bus_node_flag::pfail));
    const auto fails = sends_of(a, redis_bus_type::fail);
    BOOST_TEST(fails.size() == 4U);  // to everyone it knows, c included
    const auto f = decode(a._send[0].second);
    BOOST_TEST(redis_bus_id_text(std::get<redis_bus_fail>(f._payload)._node) ==
               redis_bus_id_text(k_c));
    // ...but a replica's report does not count.
    auto m2 = joined();
    (void)m2.tick(k_t0 + k_timeout / 2 + 1);
    (void)m2.tick(k_t0 + k_timeout / 2 + k_timeout + 10);
    (void)m2.on_message(ping_from(node_r(), {gossip_of(node_c(), redis_bus_node_flag::pfail)}),
                        std::nullopt, "10.0.0.1", now);
    BOOST_TEST(!m2.node(k_c)->is(redis_bus_node_flag::fail));
}

BOOST_AUTO_TEST_CASE(fail_messages_mark_nodes_and_fail_is_cleared_by_redis_rules) {
    auto m = joined();
    (void)m.on_message(msg(redis_bus_type::fail, node_b(), redis_bus_fail{k_r}), std::nullopt,
                       "10.0.0.1", k_t0 + 10);
    (void)m.on_message(msg(redis_bus_type::fail, node_b(), redis_bus_fail{k_a}), std::nullopt,
                       "10.0.0.1", k_t0 + 10);
    (void)m.on_message(msg(redis_bus_type::fail, node_b(), redis_bus_fail{k_me}), std::nullopt,
                       "10.0.0.1", k_t0 + 10);
    BOOST_TEST(m.node(k_r)->is(redis_bus_node_flag::fail));
    BOOST_TEST(m.node(k_a)->is(redis_bus_node_flag::fail));
    // The replica answers: cleared at once. The primary with slots answers
    // too soon: still failed (a replica may be taking over).
    (void)m.on_message(ping_from(node_r(), {}, redis_bus_type::pong), k_r, "10.0.0.1", k_t0 + 20);
    (void)m.on_message(ping_from(node_a(), {}, redis_bus_type::pong), k_a, "10.0.0.1", k_t0 + 20);
    BOOST_TEST(!m.node(k_r)->is(redis_bus_node_flag::fail));
    BOOST_TEST(m.node(k_a)->is(redis_bus_node_flag::fail));
    (void)m.on_message(ping_from(node_a(), {}, redis_bus_type::pong), k_a, "10.0.0.1",
                       k_t0 + 2 * k_timeout + 100);
    BOOST_TEST(!m.node(k_a)->is(redis_bus_node_flag::fail));
}

BOOST_AUTO_TEST_CASE(slots_follow_the_highest_config_epoch) {
    auto m = joined();
    // r takes a's slots in a failover at epoch 4.
    auto promoted = node_r();
    promoted._replica_of = {};
    promoted._slots = range(0, 5460);
    promoted._epoch = 4;
    (void)m.on_message(ping_from(promoted), std::nullopt, "10.0.0.1", k_t0 + 10);
    BOOST_TEST(redis_bus_id_text(m.slot_owner(100)) == redis_bus_id_text(k_r));
    BOOST_TEST(m.node(k_a)->slot_count() == 0U);
    // a comes back still claiming them at epoch 1: it is sent UPDATE.
    auto a = m.on_message(ping_from(node_a()), std::nullopt, "10.0.0.1", k_t0 + 20);
    BOOST_TEST(redis_bus_id_text(m.slot_owner(100)) == redis_bus_id_text(k_r));
    const auto updates = sends_of(a, redis_bus_type::update);
    BOOST_REQUIRE_EQUAL(updates.size(), 1U);
    BOOST_TEST(updates[0] == k_a);
    for (const auto& [to, f] : a._send) {
        const auto d = decode(f);
        if (d.type() == redis_bus_type::update) {
            const auto& u = std::get<redis_bus_update>(d._payload);
            BOOST_TEST(u._node == k_r);
            BOOST_TEST(u._config_epoch == 4U);
            BOOST_TEST(redis_bus_slot_owned(u._slots, 5460));
        }
    }
    // An UPDATE reassigns slots the same way.
    redis_bus_update u;
    u._node = k_b;
    u._config_epoch = 9;
    u._slots = range(0, 10);
    (void)m.on_message(msg(redis_bus_type::update, node_c(), u), std::nullopt, "10.0.0.1",
                       k_t0 + 30);
    BOOST_TEST(redis_bus_id_text(m.slot_owner(5)) == redis_bus_id_text(k_b));
    BOOST_TEST(m.node(k_b)->_config_epoch == 9U);
}

BOOST_AUTO_TEST_CASE(the_member_claims_and_releases_slots) {
    auto m = joined();
    BOOST_TEST(m.current_epoch() == 3U);
    const auto e = m.claim_slots({42, 43});
    BOOST_TEST(e == 4U);
    BOOST_TEST(m.config_epoch() == 4U);
    BOOST_TEST(redis_bus_slot_owned(m.slots(), 42));
    BOOST_TEST(redis_bus_id_text(m.slot_owner(43)) == redis_bus_id_text(k_me));
    BOOST_TEST(!redis_bus_slot_owned(m.node(k_a)->_slots, 42));
    const auto f = decode(m.ping_frame(redis_bus_type::ping, nullptr));
    BOOST_TEST(redis_bus_slot_owned(f._header._slots, 42));
    BOOST_TEST(f._header._config_epoch == 4U);
    // a still claims 42 at epoch 1: it gets an UPDATE about this member.
    auto a = m.on_message(ping_from(node_a()), std::nullopt, "10.0.0.1", k_t0 + 10);
    BOOST_TEST(sends_of(a, redis_bus_type::update).size() == 1U);
    BOOST_TEST(redis_bus_id_text(m.slot_owner(42)) == redis_bus_id_text(k_me));
    m.release_slot(42, k_b);
    BOOST_TEST(!redis_bus_slot_owned(m.slots(), 42));
    BOOST_TEST(redis_bus_id_text(m.slot_owner(42)) == redis_bus_id_text(k_b));
}

BOOST_AUTO_TEST_CASE(a_member_with_slots_votes_once_per_epoch) {
    auto m = joined();
    (void)m.claim_slots({6000});  // epoch 4, from b
    std::vector<std::uint64_t> guarded;
    m.set_vote_guard([&](std::uint64_t epoch, const redis_bus_node_id& primary) {
        BOOST_TEST(primary == k_a);
        guarded.push_back(epoch);
        return true;
    });
    // a fails; r asks for votes at epoch 5.
    (void)m.on_message(msg(redis_bus_type::fail, node_b(), redis_bus_fail{k_a}), std::nullopt,
                       "10.0.0.1", k_t0 + 10);
    auto req = msg(redis_bus_type::failover_auth_request, node_r(), std::monostate{}, 5);
    req._header._slots = range(0, 5460);
    req._header._config_epoch = 1;
    auto a = m.on_message(req, std::nullopt, "10.0.0.1", k_t0 + 20);
    BOOST_TEST(sends_of(a, redis_bus_type::failover_auth_ack) ==
               std::vector<redis_bus_node_id>{k_r});
    BOOST_TEST(m.last_vote_epoch() == 5U);
    BOOST_TEST(guarded == std::vector<std::uint64_t>{5});
    // Again in the same epoch: refused.
    a = m.on_message(req, std::nullopt, "10.0.0.1", k_t0 + 30);
    BOOST_TEST(sends_of(a, redis_bus_type::failover_auth_ack).empty());
    // A new epoch soon after, for the same primary: refused (2 x timeout).
    auto req6 = req;
    req6._header._current_epoch = 6;
    a = m.on_message(req6, std::nullopt, "10.0.0.1", k_t0 + 40);
    BOOST_TEST(sends_of(a, redis_bus_type::failover_auth_ack).empty());
    // Later it is granted.
    auto req7 = req;
    req7._header._current_epoch = 7;
    a = m.on_message(req7, std::nullopt, "10.0.0.1", k_t0 + 2 * k_timeout + 100);
    BOOST_TEST(sends_of(a, redis_bus_type::failover_auth_ack).size() == 1U);
}

BOOST_AUTO_TEST_CASE(votes_are_refused_by_each_rule) {
    auto fresh = [] {
        auto m = joined();
        (void)m.claim_slots({6000});
        return m;
    };
    auto req = msg(redis_bus_type::failover_auth_request, node_r(), std::monostate{}, 5);
    req._header._slots = range(0, 5460);
    auto acks = [](redis_cluster_member& m, const redis_bus_message& r) {
        return sends_of(m.on_message(r, std::nullopt, "10.0.0.1", k_t0 + 20),
                        redis_bus_type::failover_auth_ack)
            .size();
    };
    {
        auto m = joined();  // no slots: does not vote
        (void)m.on_message(msg(redis_bus_type::fail, node_b(), redis_bus_fail{k_a}), std::nullopt,
                           "10.0.0.1", k_t0 + 10);
        BOOST_TEST(acks(m, req) == 0U);
    }
    {
        auto m = fresh();  // primary not failed
        BOOST_TEST(acks(m, req) == 0U);
        auto forced = req;  // CLUSTER FAILOVER: the replica asks for a forced ack
        forced._header._message_flags[0] |= redis_bus_message_flag::force_ack;
        BOOST_TEST(acks(m, forced) == 1U);
    }
    {
        auto m = fresh();
        (void)m.on_message(msg(redis_bus_type::fail, node_b(), redis_bus_fail{k_a}), std::nullopt,
                           "10.0.0.1", k_t0 + 10);
        auto old = req;  // the member is at epoch 5 now; a request at 4 is stale
        (void)m.on_message(ping_from(node_b()), std::nullopt, "10.0.0.1", k_t0 + 11);
        old._header._current_epoch = 3;
        BOOST_TEST(acks(m, old) == 0U);
        auto newer_owner = req;  // claims slot 6000, owned at epoch 4 by the member
        newer_owner._header._slots = range(5999, 6001);
        BOOST_TEST(acks(m, newer_owner) == 0U);
        auto from_primary =
            msg(redis_bus_type::failover_auth_request, node_b(), std::monostate{}, 5);
        BOOST_TEST(acks(m, from_primary) == 0U);
        // The guard says another gateway voted in this epoch already.
        m.set_vote_guard([](std::uint64_t, const redis_bus_node_id&) { return false; });
        BOOST_TEST(acks(m, req) == 0U);
        m.set_vote_guard(nullptr);
        BOOST_TEST(acks(m, req) == 1U);
    }
}

BOOST_AUTO_TEST_CASE(colliding_config_epochs_move_the_larger_id_on) {
    auto m = joined();
    (void)m.claim_slots({42});  // config epoch 4
    auto a_at_4 = node_a();
    a_at_4._epoch = 4;
    (void)m.on_message(ping_from(a_at_4), std::nullopt, "10.0.0.1", k_t0 + 10);
    // 'a...' < 'e...': this member takes a new epoch.
    BOOST_TEST(m.config_epoch() == 5U);
    BOOST_TEST(m.current_epoch() == 5U);
}

BOOST_AUTO_TEST_CASE(forgotten_nodes_stay_out_of_the_view_for_a_minute) {
    auto m = joined();
    m.forget(k_c, k_t0);
    BOOST_TEST(m.node(k_c) == nullptr);
    BOOST_TEST(m.slot_owner(12000) == redis_bus_node_id{});
    (void)m.on_message(ping_from(node_a(), {gossip_of(node_c())}), std::nullopt, "10.0.0.1",
                       k_t0 + 1000);
    for (const auto& [nid, n] : m.nodes()) {
        BOOST_TEST(!n.is(redis_bus_node_flag::handshake));
    }
    (void)m.on_message(ping_from(node_a(), {gossip_of(node_c())}), std::nullopt, "10.0.0.1",
                       k_t0 + 61000);
    bool dialling = false;
    for (const auto& [nid, n] : m.nodes()) {
        dialling = dialling || n.is(redis_bus_node_flag::handshake);
    }
    BOOST_TEST(dialling);
}

BOOST_AUTO_TEST_CASE(redis_8_internal_secrets_are_echoed_at_their_minimum) {
    redis_member_config c;
    c._id = k_me;
    c._port = 7100;
    c._bus_port = 17100;
    c._dialect = {redis_bus_flavour::redis, 8, 4};
    redis_cluster_member m(c);
    auto with_secret = [](const fake_node& n, char fill) {
        redis_bus_ping p;
        redis_bus_ext_internal_secret s;
        s._secret.fill(fill);
        p._extensions.emplace_back(s);
        return msg(redis_bus_type::meet, n, p);
    };
    (void)m.on_message(with_secret(node_a(), '7'), std::nullopt, "10.0.0.1", k_t0);
    (void)m.on_message(with_secret(node_b(), '3'), std::nullopt, "10.0.0.1", k_t0);
    (void)m.on_message(with_secret(node_c(), '9'), std::nullopt, "10.0.0.1", k_t0);
    auto f = redis_bus_decode(m.ping_frame(redis_bus_type::ping, nullptr), c._dialect);
    BOOST_REQUIRE(f.has_value());
    const auto& ext = std::get<redis_bus_ping>(f->_payload)._extensions.back();
    BOOST_TEST(std::get<redis_bus_ext_internal_secret>(ext)._secret[0] == '3');
}

BOOST_AUTO_TEST_CASE(light_pubsub_and_full_pubsub_are_handed_up) {
    auto m = joined();
    auto a = m.on_message(msg(redis_bus_type::publish, node_a(), redis_bus_publish{"ch", "hi"}),
                          std::nullopt, "10.0.0.1", k_t0);
    BOOST_REQUIRE_EQUAL(a._published.size(), 1U);
    BOOST_TEST(!a._published[0].first);
    BOOST_TEST(a._published[0].second._message == "hi");
    redis_bus_message light;
    light._light = true;
    light._type = static_cast<std::uint16_t>(redis_bus_type::publishshard);
    light._payload = redis_bus_publish{"{s}c", "x"};
    a = m.on_message(light, std::nullopt, "10.0.0.1", k_t0);
    BOOST_REQUIRE_EQUAL(a._published.size(), 1U);
    BOOST_TEST(a._published[0].first);
}

BOOST_AUTO_TEST_CASE(cluster_state_needs_every_slot_owned_and_up) {
    auto m = joined();
    BOOST_TEST(m.cluster_ok());
    (void)m.on_message(msg(redis_bus_type::fail, node_b(), redis_bus_fail{k_c}), std::nullopt,
                       "10.0.0.1", k_t0 + 10);
    BOOST_TEST(!m.cluster_ok());
    BOOST_TEST(decode(m.ping_frame(redis_bus_type::ping, nullptr))._header._state == 1U);
}
