// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Unit tests for redis_cluster_member_view.hpp: the cluster a member
/// shows its gateway's clients (redis-migration-tooling task 13c).

#define BOOST_TEST_MODULE redis_cluster_member_view_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster_member_record.hpp>
#include <kythira/redis/redis_cluster_member_view.hpp>
#include <kythira/redis/redis_cluster_member_view_order.hpp>

#include <string>
#include <vector>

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
            {"dialect", "redis 7.2"},
            {"seed", "10.0.0.1:7000@17000"}};
}

/// A `MEET` from node `c` at 10.0.0.<n>:700<n>, a primary owning
/// `[first, last]` under config epoch `epoch`, or a replica of `primary`.
auto meet(char c, int n, std::uint16_t first, std::uint16_t last, std::uint64_t epoch,
          std::optional<char> primary = std::nullopt, std::string name = {}) -> redis_bus_message {
    redis_bus_message m;
    m._type = static_cast<std::uint16_t>(redis_bus_type::meet);
    m._header._sender = id(c);
    m._header._port = static_cast<std::uint16_t>(7000 + n);
    m._header._bus_port = static_cast<std::uint16_t>(17000 + n);
    m._header._ip = "10.0.0." + std::to_string(n);
    m._header._current_epoch = 5;
    m._header._config_epoch = epoch;
    if (primary) {
        m._header._flags = redis_bus_node_flag::replica;
        m._header._replica_of = id(*primary);
    } else {
        m._header._flags = redis_bus_node_flag::primary;
        for (auto s = first; s <= last && first <= last; ++s) {
            redis_bus_set_slot(m._header._slots, s, true);
        }
    }
    redis_bus_ping p;
    if (!name.empty()) {
        p._extensions.emplace_back(redis_bus_ext_hostname{name});
        p._extensions.emplace_back(redis_bus_ext_human_nodename{name});
        m._header._message_flags[0] |= redis_bus_message_flag::ext_data;
    }
    m._payload = p;
    return m;
}

/// A member at 10.0.0.9:6379@16379 in a cluster of a Redis primary `a`
/// (slots 0-8191) with its replica `b`, and a second Kythira member `k`;
/// the member itself owns 8192-8999 and 9001-16383 are nobody's.
auto cluster() -> redis_cluster_member {
    auto c = redis_member_config_of(options(), "10.0.0.9", 6379, 16379);
    BOOST_REQUIRE(c.has_value());
    redis_cluster_member m(*c);
    (void)m.on_message(meet('a', 1, 0, 8191, 1), std::nullopt, "10.0.0.1", 1000);
    (void)m.on_message(meet('b', 2, 1, 0, 1, 'a'), std::nullopt, "10.0.0.2", 1000);
    (void)m.on_message(meet('c', 3, 9000, 9000, 2, std::nullopt, "kythira-2"), std::nullopt,
                       "10.0.0.3", 1000);
    std::vector<std::uint16_t> mine;
    for (std::uint16_t s = 8192; s < 9000; ++s) {
        mine.push_back(s);
    }
    (void)m.claim_slots(mine);
    return m;
}

auto lines_of(const std::string& text) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::size_t at = 0;
    while (at < text.size()) {
        const auto nl = text.find('\n', at);
        out.push_back(text.substr(at, nl - at));
        at = nl + 1;
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_view_routes_each_slot_to_its_owner) {
    const auto m = cluster();
    const auto v = redis_member_view_of(m);
    BOOST_TEST(v._self == std::string(40, 'e'));
    BOOST_TEST(v._shard_id == std::string(40, 'f'));
    BOOST_REQUIRE_EQUAL(v._nodes.size(), 4U);
    BOOST_TEST(v._nodes.front()._id == v._self);  // this member first

    BOOST_TEST(v.redirect(0).value_or("") == "MOVED 0 10.0.0.1:7001");
    BOOST_TEST(v.redirect(8191).value_or("") == "MOVED 8191 10.0.0.1:7001");
    BOOST_TEST(!v.redirect(8192).has_value());  // this member's
    BOOST_TEST(!v.redirect(9000).has_value());  // another Kythira member's
    BOOST_TEST(v.redirect(9001).value_or("") == "CLUSTERDOWN Hash slot not served");
    BOOST_TEST(!v._ok);  // unowned slots
}

BOOST_AUTO_TEST_CASE(cluster_nodes_lists_every_node_as_redis_does) {
    const auto v = redis_member_view_of(cluster());
    const auto lines = lines_of(redis_member_view_nodes_text(v));
    BOOST_REQUIRE_EQUAL(lines.size(), 4U);
    BOOST_TEST(lines[0].starts_with(std::string(40, 'e') +
                                    " 10.0.0.9:6379@16379,kythira-1 myself,master - 0 0 "));
    BOOST_TEST(lines[0].ends_with(" connected 8192-8999"));
    std::string a;
    std::string b;
    for (const auto& l : lines) {
        if (l.starts_with(std::string(40, 'a'))) {
            a = l;
        } else if (l.starts_with(std::string(40, 'b'))) {
            b = l;
        }
    }
    BOOST_TEST(a.find(" 10.0.0.1:7001@17001 master - ") != std::string::npos);
    BOOST_TEST(a.ends_with(" 0-8191"));
    BOOST_TEST(b.find(" slave " + std::string(40, 'a') + " ") != std::string::npos);

    // The member's own parser of Redis's output reads it back.
    const auto parsed = redis_parse_cluster_nodes(redis_member_view_nodes_text(v));
    BOOST_REQUIRE(parsed.has_value());
    BOOST_TEST(parsed->size() == 4U);
}

BOOST_AUTO_TEST_CASE(cluster_slots_and_shards_group_by_owner) {
    const auto v = redis_member_view_of(cluster());
    const auto rows = redis_member_view_slots(v);
    BOOST_REQUIRE_EQUAL(rows.size(), 3U);
    BOOST_TEST(rows[0]._first == 0);
    BOOST_TEST(rows[0]._last == 8191);
    BOOST_REQUIRE_EQUAL(rows[0]._nodes.size(), 2U);  // a and its replica b
    BOOST_TEST(v._nodes[rows[0]._nodes[0]]._id == std::string(40, 'a'));
    BOOST_TEST(v._nodes[rows[0]._nodes[1]]._id == std::string(40, 'b'));
    BOOST_TEST(rows[1]._first == 8192);
    BOOST_TEST(rows[1]._last == 8999);
    BOOST_TEST(rows[2]._first == 9000);
    BOOST_TEST(rows[2]._last == 9000);

    const auto shards = redis_member_view_shards(v);
    BOOST_REQUIRE_EQUAL(shards.size(), 3U);  // e, a (+b), c
    for (const auto& sh : shards) {
        if (v._nodes[sh.front()]._id == std::string(40, 'a')) {
            BOOST_TEST(sh.size() == 2U);
        }
    }

    const auto info = redis_member_view_info_text(v);
    BOOST_TEST(info.starts_with("cluster_state:fail\r\n"));
    BOOST_TEST(info.find("cluster_slots_assigned:9001\r\n") != std::string::npos);
    BOOST_TEST(info.find("cluster_known_nodes:4\r\n") != std::string::npos);
    BOOST_TEST(info.find("cluster_size:3\r\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(flags_follow_redis_order) {
    BOOST_TEST(redis_member_view_flags(0) == "noflags");
    BOOST_TEST(redis_member_view_flags(redis_bus_node_flag::myself |
                                       redis_bus_node_flag::primary) == "myself,master");
    BOOST_TEST(redis_member_view_flags(redis_bus_node_flag::primary | redis_bus_node_flag::fail |
                                       redis_bus_node_flag::pfail) == "master,fail?,fail");
    BOOST_TEST(redis_member_view_flags(redis_bus_node_flag::replica |
                                       redis_bus_node_flag::nofailover) == "slave,nofailover");
}

BOOST_AUTO_TEST_CASE(an_importing_slot_is_served_only_after_asking) {
    auto m = cluster();
    m.set_importing(100, id('a'));
    const auto v = redis_member_view_of(m);
    BOOST_TEST(v.redirect(100).value_or("") == "MOVED 100 10.0.0.1:7001");
    BOOST_TEST(!v.redirect(100, true).has_value());
    BOOST_TEST(v.redirect(101, true).value_or("") == "MOVED 101 10.0.0.1:7001");
    const auto text = redis_member_view_nodes_text(v);
    BOOST_TEST(text.find(" [100-<-" + std::string(40, 'a') + "]\n") != std::string::npos);
    BOOST_TEST(redis_parse_cluster_nodes(text).has_value());

    // The end of the import: the slot is the member's under a new epoch.
    const auto before = m.config_epoch();
    const auto epoch = m.finish_import(100);
    BOOST_TEST(epoch > before);
    BOOST_TEST(m.importing().empty());
    const auto after = redis_member_view_of(m);
    BOOST_TEST(!after.redirect(100).has_value());
    BOOST_TEST(after._importing.empty());
}

BOOST_AUTO_TEST_CASE(a_member_client_gets_the_retry_error_as_clusterdown) {
    // A cluster client retries -CLUSTERDOWN; Kythira's -ERR ..., retry is
    // a plain error to it.
    BOOST_TEST(redis_member_client_reply("-ERR shard has no reachable leader, retry\r\n") ==
               "-CLUSTERDOWN shard has no reachable leader, retry\r\n");
    BOOST_TEST(redis_member_client_reply("-ERR timeout submitting to shard, retry\r\n") ==
               "-CLUSTERDOWN timeout submitting to shard, retry\r\n");
    // Anything else passes through: a value, a final error, another
    // code, a retry that is not the reply's end, an array holding one.
    for (const std::string r :
         {"+OK\r\n", ":7\r\n", "$5\r\n, retry\r\n", "-ERR no shard owns this key\r\n",
          "-TRYAGAIN Multiple keys request during rehashing of slot\r\n",
          "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n",
          "-ERR too many authentication failures from this address, retry later\r\n",
          "*2\r\n:1\r\n-ERR shard has no reachable leader, retry\r\n"}) {
        BOOST_TEST(redis_member_client_reply(r) == r);
    }
}

// The lost INCR seen after an export (go:721 = 196 < 197 acknowledged,
// the key left in Kythira as 1): the worker's tick read a view before
// the export's last step gave its slots to a Redis node, and stored it
// after the step's own view, so for one tick the slot was served here
// again and a client's INCR created the key in Kythira.
BOOST_AUTO_TEST_CASE(a_view_read_before_an_export_never_replaces_the_exports) {
    auto m = cluster();
    redis_member_view_order order;
    const auto self = redis_member_view_of(m)._self;

    const auto tick_read = order.number();
    const auto tick_view = redis_member_view_of(m);  // still owns 8192
    m.release_slot(8192, id('a'));
    const auto step_read = order.number();
    const auto step_view = redis_member_view_of(m);

    // The step stores first; the tick's, read earlier, arrives late.
    BOOST_REQUIRE(order.admit(self, step_read));
    auto stored = step_view;
    if (order.admit(self, tick_read)) {
        stored = tick_view;
    }
    BOOST_TEST(!tick_view.redirect(8192).has_value());
    BOOST_TEST(stored.redirect(8192).value_or("") == "MOVED 8192 10.0.0.1:7001");

    // Reads in their own order are each stored.
    BOOST_TEST(order.admit(self, order.number()));
    BOOST_TEST(order.admit(self, order.number()));
}

BOOST_AUTO_TEST_CASE(a_withdrawn_view_does_not_come_back) {
    redis_member_view_order order;
    const std::string self(40, 'e');
    const std::string other(40, 'd');
    const auto before = order.number();
    BOOST_TEST(order.admit(other, order.number()));
    order.withdraw(self);
    BOOST_TEST(!order.admit(self, before));          // read before it stopped
    BOOST_TEST(order.admit(self, order.number()));   // taken over here again
    BOOST_TEST(order.admit(other, order.number()));  // each member apart
}
