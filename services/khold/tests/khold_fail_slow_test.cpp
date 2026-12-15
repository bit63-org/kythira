// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// FailSlowDetector (.kiro/specs/khold-block-service/ task 10, Requirement
// 9.5): a member is slow once its p99 has stayed above slow_factor times
// its peers' median and above the floor for slow_window, and fine again
// after as long below. Time is synthetic: every sample and check names it.
#define BOOST_TEST_MODULE khold_fail_slow_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/fail_slow.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

namespace kh = kythira::khold;
using namespace std::chrono_literals;
using clock_type = kh::FailSlowDetector::clock;

namespace {

auto options() -> kh::FailSlowOptions {
    kh::FailSlowOptions o;
    o.slow_factor = 4.0;
    o.slow_window = 1000ms;
    o.sample_window = 500ms;
    o.slow_floor = 2ms;
    o.min_samples = 10;
    return o;
}

// Ten samples per member over the 100 ms before `now`.
auto feed(kh::FailSlowDetector& d, clock_type::time_point now,
          const std::vector<std::chrono::microseconds>& per_member) -> void {
    for (int k = 0; k < 10; ++k) {
        const auto at = now - 100ms + (k * 10ms);
        for (std::uint64_t m = 0; m < per_member.size(); ++m) {
            d.record(m + 1, per_member[m], at);
        }
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_member_is_slow_only_after_the_window, *boost::unit_test::timeout(10)) {
    kh::FailSlowDetector d{options()};
    const auto t0 = clock_type::now();
    std::vector<std::uint64_t> none;
    for (auto t = t0; t < t0 + 900ms; t += 100ms) {
        feed(d, t, {1000us, 20000us, 1500us});
        BOOST_TEST(d.slow(t) == none);
    }
    const auto t = t0 + 1000ms;
    feed(d, t, {1000us, 20000us, 1500us});
    BOOST_TEST(d.slow(t) == std::vector<std::uint64_t>{2});
}

BOOST_AUTO_TEST_CASE(a_break_restarts_the_window_and_recovery_takes_as_long,
                     *boost::unit_test::timeout(10)) {
    kh::FailSlowDetector d{options()};
    auto t = clock_type::now();
    for (int k = 0; k < 6; ++k, t += 100ms) {
        feed(d, t, {1000us, 20000us, 1500us});
        (void)d.slow(t);
    }
    // Fine for one sample window: the slow streak is broken.
    t += 600ms;
    feed(d, t, {1000us, 1000us, 1500us});
    BOOST_TEST(d.slow(t).empty());
    for (int k = 0; k < 9; ++k) {
        t += 100ms;
        feed(d, t, {1000us, 20000us, 1500us});
        BOOST_TEST(d.slow(t).empty());
    }
    t += 600ms;
    feed(d, t, {1000us, 20000us, 1500us});
    BOOST_TEST(d.slow(t) == std::vector<std::uint64_t>{2});
    // Recovered: still slow until it has been fine for the whole window.
    t += 600ms;
    feed(d, t, {1000us, 1000us, 1500us});
    BOOST_TEST(d.slow(t) == std::vector<std::uint64_t>{2});
    for (int k = 0; k < 9; ++k) {
        t += 100ms;
        feed(d, t, {1000us, 1000us, 1500us});
        (void)d.slow(t);
    }
    t += 100ms;
    feed(d, t, {1000us, 1000us, 1500us});
    BOOST_TEST(d.slow(t).empty());
}

BOOST_AUTO_TEST_CASE(the_floor_and_the_factor_both_apply, *boost::unit_test::timeout(10)) {
    // 1.5 ms is 20 times its peers but under the 2 ms floor; 3 ms is over
    // the floor but under 4 times its peers' 1 ms; 5 ms is both.
    kh::FailSlowDetector under_floor{options()};
    kh::FailSlowDetector under_factor{options()};
    kh::FailSlowDetector both{options()};
    auto t = clock_type::now();
    for (int k = 0; k <= 12; ++k, t += 100ms) {
        feed(under_floor, t, {50us, 1500us, 100us});
        feed(under_factor, t, {1000us, 3000us, 1000us});
        feed(both, t, {1000us, 5000us, 1000us});
        BOOST_TEST(under_floor.slow(t).empty());
        BOOST_TEST(under_factor.slow(t).empty());
        (void)both.slow(t);
    }
    BOOST_TEST(both.slow(t - 100ms) == std::vector<std::uint64_t>{2});
}

BOOST_AUTO_TEST_CASE(too_few_samples_or_no_peers_judge_nobody, *boost::unit_test::timeout(10)) {
    auto o = options();
    o.slow_window = 0ms;
    kh::FailSlowDetector d{o};
    const auto t = clock_type::now();
    for (int k = 0; k < 9; ++k) {
        d.record(1, 1000us, t);
        d.record(2, 50000us, t);
    }
    BOOST_TEST(d.slow(t).empty());  // nine samples each
    BOOST_TEST(!d.p99(2).has_value());
    d.record(2, 50000us, t);
    BOOST_TEST(d.slow(t).empty());  // member 2 has no judged peer
    d.record(1, 1000us, t);
    BOOST_TEST(d.slow(t) == std::vector<std::uint64_t>{2});
    BOOST_TEST((d.p99(2) == std::optional<clock_type::duration>{50000us}));
    // Old samples leave the window.
    BOOST_TEST(d.slow(t + 2s).size() == 1U);  // the verdict holds unjudged
    BOOST_TEST(!d.p99(2).has_value());
    d.clear();
    BOOST_TEST(d.slow(t).empty());
}
