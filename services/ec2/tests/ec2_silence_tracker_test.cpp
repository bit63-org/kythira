// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The silence tracker (`.kiro/specs/ec2-controller-scale/` task 11,
// Requirement 8): the per-cell rate limit, mass silence entered, refused,
// alarmed and left (by recovery or by an operator), planned drains, a new
// leader's warming window, describe and metrics. The scale harness's
// mass-silence world with the brake is in ec2_scale_harness_test.

#define BOOST_TEST_MODULE ec2_silence_tracker_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_silence_tracker.hpp>

#include <cstdint>
#include <vector>

namespace ec2 = kythira::ec2;
using ec2::silence_action;
using ec2::silence_answer;

namespace {

constexpr std::int64_t k_minute = 60'000;
// Trackers in these tests started long ago, so they are not warming.
constexpr std::int64_t k_t0 = 10 * k_minute;

auto tracker(std::uint64_t servers, ec2::silence_alarm alarm = {}) -> ec2::silence_tracker {
    ec2::silence_tracker t{{}, 0, std::move(alarm)};
    t.set_cell_size(1, servers, k_t0);
    return t;
}

}  // namespace

// Requirement 8.1: at most 1% of the cell's servers per minute, one token
// covering every action for a server, refilled over time.
BOOST_AUTO_TEST_CASE(rate_limit_is_one_percent_per_minute) {
    auto t = tracker(1000);  // 10 tokens a minute; 5% is 50 servers
    // The bucket starts empty and fills over a minute.
    t.silent(1, 1, k_t0);
    BOOST_TEST(
        (t.request(1, 1, silence_action::declare_lost, k_t0) == silence_answer::rate_limited));
    const auto later = k_t0 + k_minute;
    for (std::uint64_t s = 2; s <= 30; ++s) {
        t.silent(1, s, later - 30'000);  // 30 servers: under the 50 of mass silence
    }
    std::uint64_t granted = 0;
    for (std::uint64_t s = 1; s <= 30; ++s) {
        if (t.request(1, s, silence_action::hold_failover, later) == silence_answer::granted) {
            ++granted;
        }
    }
    BOOST_TEST(granted == 10U);
    // A server with a token gets its other actions without another one.
    BOOST_TEST((t.request(1, 1, silence_action::declare_lost, later) == silence_answer::granted));
    BOOST_TEST(
        (t.request(1, 1, silence_action::instance_status, later) == silence_answer::granted));
    // Six seconds refill one token.
    BOOST_TEST((t.request(1, 11, silence_action::hold_failover, later + 6'000) ==
                silence_answer::granted));
    BOOST_TEST((t.request(1, 12, silence_action::hold_failover, later + 6'000) ==
                silence_answer::rate_limited));
    const auto st = t.describe(1, later + 6'000);
    BOOST_TEST((st._state == ec2::cell_silence_state::normal));
    BOOST_TEST(st._pending.size() == 19U);  // 12..30 still wait
    BOOST_TEST(!st._pending.contains(1));
    // A server heard again needs nothing and waits for nothing.
    t.heard(1, 12, later + 7'000);
    BOOST_TEST((t.request(1, 12, silence_action::hold_failover, later + 7'000) ==
                silence_answer::not_silent));
    BOOST_TEST(!t.describe(1, later + 7'000)._pending.contains(12));
}

// A small cell still gets one token a minute (30 servers: 0.3 by the
// fraction; one quiet server is 3%, under mass silence).
BOOST_AUTO_TEST_CASE(small_cells_get_at_least_one_token) {
    auto t = tracker(30);
    t.silent(1, 3, k_t0);
    BOOST_TEST((t.request(1, 3, silence_action::declare_lost, k_t0 + k_minute) ==
                silence_answer::granted));
}

// Requirement 8.2: more than 5% quiet within 60 s enters mass silence,
// refuses everything (even servers holding tokens), raises the alarm and
// lists who waits; recovery below 2.5% quiet leaves it.
BOOST_AUTO_TEST_CASE(mass_silence_enters_refuses_and_recovers) {
    std::vector<bool> alarms;
    auto t = tracker(1000, [&](const ec2::cell_silence_status& s, bool entered) {
        BOOST_TEST(s._cell == 1U);
        alarms.push_back(entered);
    });
    const auto at = k_t0 + 2 * k_minute;  // a full bucket
    t.silent(1, 1, at);
    BOOST_TEST((t.request(1, 1, silence_action::declare_lost, at) == silence_answer::granted));
    for (std::uint64_t s = 2; s <= 50; ++s) {
        t.silent(1, s, at + 1'000);
    }
    BOOST_TEST(alarms.empty());  // 50 is 5%, not more
    t.silent(1, 51, at + 2'000);
    BOOST_REQUIRE_EQUAL(alarms.size(), 1U);
    BOOST_TEST(alarms[0]);
    BOOST_TEST((t.request(1, 1, silence_action::declare_lost, at + 3'000) ==
                silence_answer::mass_silence));
    BOOST_TEST((t.request(1, 2, silence_action::khold_resync, at + 3'000) ==
                silence_answer::mass_silence));
    auto st = t.describe(1, at + 3'000);
    BOOST_TEST((st._state == ec2::cell_silence_state::mass_silence));
    BOOST_TEST(st._entered_ms == at + 2'000);
    BOOST_TEST(st._silent_now == 51U);
    BOOST_TEST(st._pending.size() == 2U);
    BOOST_TEST((st._pending.at(2) == std::set{silence_action::khold_resync}));

    // Ageing out of the window does not end it: what is quiet now must
    // fall below 25.
    BOOST_TEST((t.describe(1, at + 5 * k_minute)._state == ec2::cell_silence_state::mass_silence));
    for (std::uint64_t s = 1; s <= 26; ++s) {
        t.heard(1, s, at + 5 * k_minute);
    }
    // 25 quiet: not below 2.5%.
    BOOST_TEST((t.describe(1, at + 5 * k_minute)._state == ec2::cell_silence_state::mass_silence));
    t.heard(1, 27, at + 5 * k_minute);  // 24 quiet now
    st = t.describe(1, at + 5 * k_minute);
    BOOST_TEST((st._state == ec2::cell_silence_state::normal));
    BOOST_REQUIRE_EQUAL(alarms.size(), 2U);
    BOOST_TEST(!alarms[1]);
    BOOST_TEST(st._entered == 1U);
    // Back to the rate limit.
    BOOST_TEST((t.request(1, 29, silence_action::declare_lost, at + 5 * k_minute) ==
                silence_answer::granted));
}

// Requirement 8.2: an operator resumes; servers already quiet no longer
// count, but a new surge enters again.
BOOST_AUTO_TEST_CASE(operator_resume) {
    auto t = tracker(100);  // mass silence above 5 servers
    const auto at = k_t0 + 2 * k_minute;
    BOOST_TEST(!t.resume(1, at));
    for (std::uint64_t s = 1; s <= 10; ++s) {
        t.silent(1, s, at);
    }
    BOOST_TEST((t.describe(1, at)._state == ec2::cell_silence_state::mass_silence));
    BOOST_TEST(t.resume(1, at + 1'000));
    BOOST_TEST((t.describe(1, at + 2'000)._state == ec2::cell_silence_state::normal));
    // One token a minute now; the bucket kept what it had.
    BOOST_TEST(
        (t.request(1, 1, silence_action::declare_lost, at + 2'000) == silence_answer::granted));
    for (std::uint64_t s = 11; s <= 15; ++s) {
        t.silent(1, s, at + 3'000);
    }
    BOOST_TEST((t.describe(1, at + 3'000)._state == ec2::cell_silence_state::normal));
    t.silent(1, 16, at + 3'000);
    BOOST_TEST((t.describe(1, at + 3'000)._state == ec2::cell_silence_state::mass_silence));
}

// Requirement 8.3: servers that go quiet during a planned drain are the
// drain's; they count from its end if they never came back.
BOOST_AUTO_TEST_CASE(planned_drain_keeps_its_deadline) {
    auto t = tracker(100);
    const auto at = k_t0 + 2 * k_minute;
    t.set_draining(1, true, at);
    for (std::uint64_t s = 1; s <= 40; ++s) {
        t.silent(1, s, at + 100);
    }
    auto st = t.describe(1, at + 200);
    BOOST_TEST((st._state == ec2::cell_silence_state::normal));
    BOOST_TEST(st._draining);
    BOOST_TEST(
        (t.request(1, 1, silence_action::hold_failover, at + 200) == silence_answer::planned));
    BOOST_TEST(st._pending.empty());
    for (std::uint64_t s = 1; s <= 37; ++s) {
        t.heard(1, s, at + 30'000);
    }
    t.set_draining(1, false, at + 40'000);
    st = t.describe(1, at + 40'000);
    BOOST_TEST(st._silent_now == 3U);
    BOOST_TEST((st._state == ec2::cell_silence_state::normal));
    BOOST_TEST(
        (t.request(1, 38, silence_action::declare_lost, at + 40'000) == silence_answer::granted));
}

// A new leader knows nothing of the last window: it refuses for one.
BOOST_AUTO_TEST_CASE(new_leader_warms_for_one_window) {
    ec2::silence_tracker t{{}, k_t0};
    t.set_cell_size(1, 1000, k_t0);
    t.silent(1, 5, k_t0 + 1'000);
    BOOST_TEST(
        (t.request(1, 5, silence_action::declare_lost, k_t0 + 59'000) == silence_answer::warming));
    BOOST_TEST(t.describe(1, k_t0 + 59'000)._warming);
    BOOST_TEST((t.request(1, 5, silence_action::declare_lost, k_t0 + k_minute) ==
                silence_answer::granted));
}

// Cells are independent.
BOOST_AUTO_TEST_CASE(cells_are_independent) {
    ec2::silence_tracker t{{}, 0};
    t.set_cell_size(1, 100, k_t0);
    t.set_cell_size(2, 100, k_t0);
    for (std::uint64_t s = 1; s <= 10; ++s) {
        t.silent(1, s, k_t0);
    }
    t.silent(2, 500, k_t0);
    BOOST_TEST((t.describe(1, k_t0)._state == ec2::cell_silence_state::mass_silence));
    BOOST_TEST((t.describe(2, k_t0)._state == ec2::cell_silence_state::normal));
    BOOST_TEST((t.request(2, 500, silence_action::declare_lost, k_t0 + k_minute) ==
                silence_answer::granted));
    BOOST_TEST((t.cells() == std::vector<std::uint32_t>{1, 2}));
}

// Requirement 8.4: describe as JSON and the counters as metrics.
BOOST_AUTO_TEST_CASE(describe_and_metrics) {
    auto t = tracker(100);
    for (std::uint64_t s = 1; s <= 6; ++s) {
        t.silent(1, s, k_t0);
    }
    (void)t.request(1, 3, silence_action::hold_failover, k_t0);
    (void)t.request(1, 3, silence_action::declare_lost, k_t0);
    const auto json = ec2::to_json(t.describe(1, k_t0));
    BOOST_TEST(json.find("\"state\":\"mass_silence\"") != std::string::npos);
    BOOST_TEST(json.find("{\"server\":3,\"actions\":[\"hold_failover\",\"declare_lost\"]}") !=
               std::string::npos);
    BOOST_TEST(json.find("\"silent_now\":6") != std::string::npos);
    const auto m = t.metrics(k_t0);
    BOOST_TEST(m.find("kythira_ec2_silence_mass{cell=\"1\"} 1") != std::string::npos);
    BOOST_TEST(m.find("kythira_ec2_silence_pending_servers{cell=\"1\"} 1") != std::string::npos);
    BOOST_TEST(m.find("kythira_ec2_silence_answers_total{cell=\"1\",action=\"declare_lost\","
                      "answer=\"refused\"} 1") != std::string::npos);
}
