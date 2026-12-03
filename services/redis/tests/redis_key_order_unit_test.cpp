// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The slot key space's routing keys and key order, and the Redis state
/// machines kept in that order (.kiro/specs/redis-general-data-types/
/// task 32, Requirement 34.1-34.2, redis_key_order.hpp).

#define BOOST_TEST_MODULE redis_key_order_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_key_order.hpp>
#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>

#include <algorithm>
#include <cstddef>
#include <random>
#include <string>
#include <vector>

using namespace kythira;
namespace rc = kythira::redis_cluster;

namespace {

using sm_type = redis_kv_state_machine<std::uint64_t>;
using mvcc_type = redis_kv_mvcc_state_machine<std::uint64_t>;

auto bytes_of(const std::string& s) -> std::vector<std::byte> {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(s[i]);
    }
    return out;
}

template<typename SM> void set(SM& sm, std::uint64_t idx, const std::string& k) {
    (void)sm.apply(encode_redis_kv_command(redis_kv_set_command{k, bytes_of("v" + k), 0}), idx);
}

/// Random keys, some sharing hashtags, some with bytes past 0x7F.
auto random_keys(std::size_t n, unsigned seed) -> std::vector<std::string> {
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> len(0, 12);
    std::uniform_int_distribution<int> byte(0, 255);
    std::uniform_int_distribution<int> tag(0, 4);
    std::vector<std::string> out;
    for (std::size_t i = 0; i < n; ++i) {
        std::string k;
        const int l = len(rng);
        for (int j = 0; j < l; ++j) {
            k += static_cast<char>(byte(rng));
        }
        if (tag(rng) == 0) {
            k = "{t" + std::to_string(tag(rng)) + "}" + k;
        }
        out.push_back(k);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

/// Keys as a slot group's scan sees them.
template<typename SM>
auto scanned(const SM& sm, std::string_view from, const std::optional<std::string>& to) {
    std::vector<std::string> out;
    sm.scan_keys(from, to, [&](const std::string& k, std::uint64_t, redis_value_type) {
        out.push_back(k);
        return true;
    });
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(routing_keys_and_boundaries, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_EQUAL(redis_routing_key(redis_keyspace::ordered, "foo"), "foo");
    const auto r = redis_routing_key(redis_keyspace::slot, "foo");  // slot 12182 = 0x2F96
    BOOST_CHECK_EQUAL(r, std::string("\x2f\x96", 2) + "foo");
    BOOST_CHECK_EQUAL(redis_slot_boundary(12182), std::string("\x2f\x96", 2));
    BOOST_CHECK(redis_is_slot_boundary(redis_slot_boundary(0)));
    BOOST_CHECK(redis_is_slot_boundary(redis_slot_boundary(16383)));
    BOOST_CHECK(!redis_is_slot_boundary(std::string("\x40\x00", 2)));  // slot 16384
    BOOST_CHECK(!redis_is_slot_boundary(r));
    BOOST_CHECK(!redis_is_slot_boundary(""));
}

// The comparator agrees with the byte order of the routing keys it stands
// for, both between keys and against routing positions, so a map in key
// order is a map in routing order and a split at a routing key is a cut.
BOOST_AUTO_TEST_CASE(the_order_is_routing_order, *boost::unit_test::timeout(60)) {
    for (const auto ks : {redis_keyspace::ordered, redis_keyspace::slot}) {
        const redis_key_order order{ks};
        const auto keys = random_keys(300, 7);
        std::vector<std::string> bounds{"", std::string(1, '\x00'), std::string(1, '\x2f'),
                                        redis_slot_boundary(12182), std::string("\xff\xff", 2)};
        for (const auto& k : keys) {
            bounds.push_back(redis_routing_key(ks, k));
            bounds.push_back(redis_routing_key(ks, k).substr(0, 1));
        }
        for (const auto& a : keys) {
            const auto ra = redis_routing_key(ks, a);
            for (const auto& b : keys) {
                BOOST_REQUIRE_EQUAL(order(a, b), ra < redis_routing_key(ks, b));
            }
            for (const auto& b : bounds) {
                BOOST_REQUIRE_EQUAL(order(a, redis_routing_bound{b}), ra < b);
                BOOST_REQUIRE_EQUAL(order(redis_routing_bound{b}, a), b < ra);
                BOOST_REQUIRE_EQUAL(order.before(a, b), ra < b);
            }
        }
    }
}

// Splits cut only at slot boundaries, a split at one keeps each slot whole,
// and absorbing every child rebuilds the group.
template<typename SM> void slot_group_splits_at_slot_boundaries() {
    SM sm(redis_keyspace::slot);
    BOOST_CHECK(sm.keyspace() == redis_keyspace::slot);
    const auto keys = random_keys(400, 11);
    std::uint64_t idx = 0;
    for (const auto& k : keys) {
        set(sm, ++idx, k);
    }
    BOOST_CHECK(!sm.can_split_at("foo"));
    BOOST_CHECK(sm.can_split_at(redis_slot_boundary(5)));
    BOOST_CHECK(SM{}.can_split_at("foo"));

    const auto cuts = sm.suggest_split_keys(4);
    BOOST_REQUIRE(!cuts.empty());
    for (const auto& c : cuts) {
        BOOST_CHECK(redis_is_slot_boundary(c));
    }
    BOOST_CHECK(std::is_sorted(cuts.begin(), cuts.end()));

    const auto children = sm.split_state(cuts);
    BOOST_REQUIRE_EQUAL(children.size(), cuts.size() + 1);
    std::size_t total = 0;
    for (std::size_t i = 0; i < children.size(); ++i) {
        SM child(redis_keyspace::slot);
        child.restore_from_snapshot(children[i], 1);
        const auto lo = i == 0 ? std::string() : cuts[i - 1];
        const auto hi = i == cuts.size() ? std::optional<std::string>() : cuts[i];
        const auto in = scanned(child, "", std::nullopt);
        for (const auto& k : in) {
            const auto r = redis_routing_key(redis_keyspace::slot, k);
            BOOST_CHECK(r >= lo);
            BOOST_CHECK(!hi || r < *hi);
        }
        // The parent's scan of the child's range names the same keys.
        BOOST_CHECK(in == scanned(sm, lo, hi));
        total += in.size();
    }
    BOOST_CHECK_EQUAL(total, keys.size());

    SM rebuilt(redis_keyspace::slot);
    for (const auto& c : children) {
        rebuilt.absorb(c, shard_range<std::string>{});
    }
    BOOST_CHECK(scanned(rebuilt, "", std::nullopt) == scanned(sm, "", std::nullopt));
    BOOST_CHECK(rebuilt.get_state() == sm.get_state());
}

BOOST_AUTO_TEST_CASE(slot_groups_split_at_slot_boundaries, *boost::unit_test::timeout(60)) {
    slot_group_splits_at_slot_boundaries<sm_type>();
    slot_group_splits_at_slot_boundaries<mvcc_type>();
}

// A scan walks routing order; a range delete still means the keys' own
// byte range, which in the slot key space is spread over every slot.
BOOST_AUTO_TEST_CASE(scans_walk_routing_order_and_range_deletes_bytes,
                     *boost::unit_test::timeout(30)) {
    sm_type sm(redis_keyspace::slot);
    std::uint64_t idx = 0;
    for (const char* k : {"foo", "bar", "app:1", "app:2", "app:3", "zz"}) {
        set(sm, ++idx, k);
    }
    auto all = scanned(sm, "", std::nullopt);
    std::vector<std::string> by_route = all;
    std::sort(by_route.begin(), by_route.end(), [](const auto& a, const auto& b) {
        return redis_routing_key(redis_keyspace::slot, a) <
               redis_routing_key(redis_keyspace::slot, b);
    });
    BOOST_CHECK(all == by_route);
    // From a slot boundary: only the slots from it on.
    const auto from = redis_slot_boundary(rc::key_slot("foo"));
    for (const auto& k : scanned(sm, from, std::nullopt)) {
        BOOST_CHECK_GE(rc::key_slot(k), rc::key_slot("foo"));
    }
    // KYTHIRA.DELPREFIX app: deletes the three app: keys whatever their
    // slots, repeating the same range until nothing is left.
    (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++idx);
    for (int round = 0; round < 3; ++round) {
        (void)sm.apply(
            encode_redis_kv_command(redis_kv_range_delete_command{"app:", "app:", "app;", 2}),
            ++idx);
    }
    std::vector<std::string> left{"bar", "foo", "zz"};
    std::sort(left.begin(), left.end(), [](const auto& a, const auto& b) {
        return redis_routing_key(redis_keyspace::slot, a) <
               redis_routing_key(redis_keyspace::slot, b);
    });
    BOOST_CHECK(scanned(sm, "", std::nullopt) == left);
}
