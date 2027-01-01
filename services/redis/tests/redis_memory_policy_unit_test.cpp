// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The memory policies' pieces (.kiro/specs/redis-general-data-types/
/// task 47, redis_memory_policy.hpp): Redis 7.4's policy names, its LFU
/// counter (evict.c's LFULogIncr and LFUDecrAndReturn) and a group's
/// share of its node's budget.

#define BOOST_TEST_MODULE redis_memory_policy_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_memory_policy.hpp>

#include <cstdint>
#include <random>

using namespace kythira::redis_memory;

BOOST_AUTO_TEST_CASE(every_redis_policy_name_round_trips) {
    for (const auto* n : {"noeviction", "allkeys-lru", "allkeys-lfu", "allkeys-random",
                          "volatile-lru", "volatile-lfu", "volatile-random", "volatile-ttl"}) {
        BOOST_REQUIRE(parse(n).has_value());
        BOOST_TEST(name(*parse(n)) == n);
    }
    BOOST_TEST(!parse("allkeys-lrm").has_value());  // not a Redis 7.4 policy
    BOOST_TEST(volatile_only(policy::volatile_ttl));
    BOOST_TEST(!volatile_only(policy::allkeys_random));
    BOOST_TEST(uses_lfu(policy::volatile_lfu));
    BOOST_TEST(uses_lru(policy::allkeys_lru));
    BOOST_TEST(!uses_lru(policy::allkeys_lfu));
}

BOOST_AUTO_TEST_CASE(the_lfu_counter_grows_logarithmically_and_decays_by_the_minute) {
    // LFULogIncr: up to LFU_INIT_VAL every access counts; past it the odds
    // are 1 / ((counter - 5) * log_factor + 1); 255 stays.
    BOOST_TEST(incremented(0, 10, 0.99) == 1);
    BOOST_TEST(incremented(5, 10, 0.99) == 6);
    BOOST_TEST(incremented(6, 10, 0.0905) == 7);  // p = 1/11
    BOOST_TEST(incremented(6, 10, 0.0910) == 6);
    BOOST_TEST(incremented(255, 0, 0.0) == 255);
    BOOST_TEST(incremented(100, 0, 0.99) == 101);  // log factor 0: always
    // A million accesses at factor 10 reach about Redis's documented 255
    // (its table: 1M hits give 255 at factor 10); 100 hits give about 10.
    std::mt19937_64 rng{7};
    std::uniform_real_distribution<double> draw(0.0, 1.0);
    std::uint8_t c = k_lfu_init;
    for (int i = 0; i < 100; ++i) {
        c = incremented(c, 10, draw(rng));
    }
    BOOST_TEST((c >= 8 && c <= 14), int(c));
    for (int i = 0; i < 1000000; ++i) {
        c = incremented(c, 10, draw(rng));
    }
    BOOST_TEST(c >= 200, int(c));

    // LFUDecrAndReturn: one off per decay-time minutes, never below 0, the
    // clock wrapping at 16 bits; decay time 0 never decays.
    const lfu l{10, 100};
    BOOST_TEST(decayed(l, 100, 1) == 10);
    BOOST_TEST(decayed(l, 103, 1) == 7);
    BOOST_TEST(decayed(l, 106, 2) == 7);
    BOOST_TEST(decayed(l, 500, 1) == 0);
    BOOST_TEST(decayed(lfu{10, 65534}, 2, 1) == 7);  // 65535 - 65534 + 2 minutes
    BOOST_TEST(decayed(l, 60000, 0) == 10);
    BOOST_TEST(minutes(0) == 0);
    BOOST_TEST(minutes(60000 * 65536LL + 120000) == 2);
    const auto a = accessed(lfu{20, 0}, 5, 1, 10, 0.99);
    BOOST_TEST(a._counter == 15);  // five periods off, then no increment
    BOOST_TEST(a._minutes == 5);
}

BOOST_AUTO_TEST_CASE(a_group_gets_its_share_of_the_node_budget) {
    BOOST_TEST(group_budget(0, 10, 100) == 0U);
    BOOST_TEST(group_budget(1000, 25, 100) == 250U);
    BOOST_TEST(group_budget(1000, 100, 100) == 1000U);
    BOOST_TEST(group_budget(1000, 0, 0) == 1000U);
    BOOST_TEST(group_budget(1000, 1, 1000000) == 1U);
    // The node is over exactly when each share is: 600 + 900 over 1000.
    BOOST_TEST(group_budget(1000, 600, 1500) == 400U);
    BOOST_TEST(group_budget(1000, 900, 1500) == 600U);
}
