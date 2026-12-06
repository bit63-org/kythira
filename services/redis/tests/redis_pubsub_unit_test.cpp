// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The gateway's pub/sub tables, message encodings and outbound queue
/// (.kiro/specs/redis-general-data-types/ task 29, redis_pubsub.hpp).

#define BOOST_TEST_MODULE redis_pubsub_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_pubsub.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <vector>

using namespace kythira::redis_pubsub;
using namespace std::chrono_literals;

namespace {

struct inbox {
    std::vector<std::string> got;
    bool accept = true;
};

auto make(std::uint64_t id, inbox& box, int protocol = 2) -> std::shared_ptr<subscriber> {
    return std::make_shared<subscriber>(
        id,
        [&box](std::string bytes) {
            box.got.push_back(std::move(bytes));
            return box.accept;
        },
        [] {}, protocol);
}

}  // namespace

BOOST_AUTO_TEST_CASE(encodings_follow_the_protocol, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_EQUAL(message(2, "c", "m"), "*3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\nm\r\n");
    BOOST_CHECK_EQUAL(message(3, "c", "m"), ">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\nm\r\n");
    BOOST_CHECK_EQUAL(pmessage(2, "c*", "cc", ""),
                      "*4\r\n$8\r\npmessage\r\n$2\r\nc*\r\n$2\r\ncc\r\n$0\r\n\r\n");
    BOOST_CHECK_EQUAL(confirmation(2, "unsubscribe", std::nullopt, 0),
                      "*3\r\n$11\r\nunsubscribe\r\n$-1\r\n:0\r\n");
    BOOST_CHECK_EQUAL(confirmation(3, "subscribe", "c", 2),
                      ">3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:2\r\n");
    BOOST_CHECK(allowed_while_subscribed("PING"));
    BOOST_CHECK(allowed_while_subscribed("PUNSUBSCRIBE"));
    BOOST_CHECK(!allowed_while_subscribed("GET"));
    BOOST_CHECK(!allowed_while_subscribed("PUBLISH"));
}

BOOST_AUTO_TEST_CASE(counts_follow_redis, *boost::unit_test::timeout(30)) {
    registry r;
    inbox box;
    auto a = make(1, box);
    BOOST_CHECK_EQUAL(r.subscribe(a, "x"), 1U);
    BOOST_CHECK_EQUAL(r.subscribe(a, "x"), 1U);  // again: no change
    BOOST_CHECK_EQUAL(r.psubscribe(a, "x*"), 2U);
    BOOST_CHECK_EQUAL(r.subscribe(a, "y"), 3U);
    BOOST_CHECK_EQUAL(r.unsubscribe(a, "nope"), 3U);
    BOOST_CHECK_EQUAL(r.unsubscribe(a, "x"), 2U);
    BOOST_CHECK_EQUAL(r.punsubscribe(a, "x*"), 1U);
    BOOST_CHECK(r.channels_of(a) == std::vector<std::string>{"y"});
    BOOST_CHECK(r.patterns_of(a).empty());
    BOOST_CHECK_EQUAL(r.unsubscribe(a, "y"), 0U);
    BOOST_CHECK(r.subscribers().empty());
    BOOST_CHECK_EQUAL(r.unsubscribe(a, "y"), 0U);
}

BOOST_AUTO_TEST_CASE(publish_reaches_channels_and_patterns, *boost::unit_test::timeout(30)) {
    registry r;
    inbox one;
    inbox two;
    inbox three;
    auto a = make(1, one);
    auto b = make(2, two, 3);
    auto c = make(3, three);
    r.subscribe(a, "news");
    r.psubscribe(a, "n*");
    r.subscribe(b, "news");
    r.psubscribe(c, "s*");
    // a twice (channel and pattern), b once; c's pattern does not match.
    BOOST_CHECK_EQUAL(r.publish("news", "hi"), 3U);
    BOOST_REQUIRE_EQUAL(one.got.size(), 2U);
    BOOST_CHECK_EQUAL(one.got[0], message(2, "news", "hi"));
    BOOST_CHECK_EQUAL(one.got[1], pmessage(2, "n*", "news", "hi"));
    BOOST_REQUIRE_EQUAL(two.got.size(), 1U);
    BOOST_CHECK_EQUAL(two.got[0], message(3, "news", "hi"));
    BOOST_CHECK(three.got.empty());
    BOOST_CHECK(r.interested("news"));
    BOOST_CHECK(r.interested("sport"));
    BOOST_CHECK(!r.interested("weather"));
    BOOST_CHECK_EQUAL(r.numsub("news"), 2U);
    BOOST_CHECK_EQUAL(r.numpat(), 2U);
    BOOST_CHECK_EQUAL(r.channel_count(), 1U);
    BOOST_CHECK(r.active_channels(std::nullopt) == std::vector<std::string>{"news"});
    BOOST_CHECK(r.active_channels(std::string_view("s*")).empty());
    // A full sink still counts: Redis counts receivers before writing.
    two.accept = false;
    BOOST_CHECK_EQUAL(r.publish("news", "again"), 3U);
    r.remove(a);
    BOOST_CHECK_EQUAL(r.publish("news", "x"), 1U);
    BOOST_CHECK_EQUAL(r.numpat(), 1U);
}

BOOST_AUTO_TEST_CASE(the_outbox_drops_past_its_bound, *boost::unit_test::timeout(30)) {
    outbox o(10);
    BOOST_CHECK(o.put("ab", "cdef"));
    BOOST_CHECK(o.put("g", "h"));
    BOOST_CHECK(!o.put("ijk", "lmn"));  // 6 + 2 + 6 > 10
    BOOST_CHECK_EQUAL(o.dropped(), 1U);
    auto got = o.take(10ms);
    BOOST_REQUIRE_EQUAL(got.size(), 2U);
    BOOST_CHECK_EQUAL(got[0].first, "ab");
    BOOST_CHECK_EQUAL(got[1].second, "h");
    BOOST_CHECK(o.take(10ms).empty());
    BOOST_CHECK(o.put("ijk", "lmn"));  // room again
    o.close();
    BOOST_CHECK(o.closed());
    BOOST_CHECK(!o.put("x", "y"));
}
