// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Rebuild pacing (.kiro/specs/khold-block-service/ task 10, Requirements
// 10.3 and 13.2): a group reconciles at the busy rate while it serves
// tenant I/O and at the idle rate once it has been quiet, and a server's
// budget holds every group it hosts to one rate between them. Time is
// synthetic.
#define BOOST_TEST_MODULE khold_rebuild_pacing_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/rebuild_pacing.hpp>

#include <chrono>
#include <cstdint>
#include <optional>

namespace kh = kythira::khold;
using namespace std::chrono_literals;

namespace {
constexpr std::uint64_t mib = std::uint64_t{1} << 20U;
const auto t0 = kh::rebuild_clock::time_point{} + 1h;
}  // namespace

BOOST_AUTO_TEST_SUITE(khold_rebuild_pacing)

BOOST_AUTO_TEST_CASE(no_tenant_io_rebuilds_at_the_idle_rate) {
    BOOST_TEST(kh::rebuild_rate_now(200 * mib, 50 * mib, std::nullopt, 200ms, t0) == 200 * mib);
}

BOOST_AUTO_TEST_CASE(recent_tenant_io_rebuilds_at_the_busy_rate_until_quiet) {
    const auto served = t0;
    BOOST_TEST(kh::rebuild_rate_now(200 * mib, 50 * mib, served, 200ms, t0 + 10ms) == 50 * mib);
    BOOST_TEST(kh::rebuild_rate_now(200 * mib, 50 * mib, served, 200ms, t0 + 199ms) == 50 * mib);
    BOOST_TEST(kh::rebuild_rate_now(200 * mib, 50 * mib, served, 200ms, t0 + 200ms) == 200 * mib);
}

BOOST_AUTO_TEST_CASE(the_busy_rate_never_exceeds_the_idle_rate) {
    BOOST_TEST(kh::rebuild_rate_now(20 * mib, 50 * mib, t0, 200ms, t0) == 20 * mib);
}

BOOST_AUTO_TEST_CASE(a_budget_starts_with_its_burst_and_then_keeps_to_its_rate) {
    kh::RebuildBudget b{100 * mib, 4 * mib};
    BOOST_TEST(!b.wait(t0).has_value());
    b.charge(4 * mib, t0);  // the burst, spent
    BOOST_TEST(!b.wait(t0).has_value());
    b.charge(4 * mib, t0);  // 4 MiB in debt: 40 ms at 100 MiB/s
    const auto w = b.wait(t0);
    BOOST_REQUIRE(w.has_value());
    BOOST_TEST(std::chrono::duration_cast<std::chrono::milliseconds>(*w).count() == 40);
    BOOST_TEST(b.wait(t0 + 20ms).has_value());
    BOOST_TEST(!b.wait(t0 + 40ms).has_value());
}

// Two groups on one server share one budget: together they stay at the
// server's rate, however many of them rebuild.
BOOST_AUTO_TEST_CASE(groups_sharing_a_budget_add_up_to_its_rate) {
    kh::RebuildBudget b{100 * mib, 4 * mib};
    std::uint64_t moved = 0;
    auto now = t0;
    const auto end = t0 + 1s;
    while (now < end) {
        for (int group = 0; group < 4; ++group) {
            if (!b.wait(now)) {
                b.charge(4 * mib, now);
                moved += 4 * mib;
            }
        }
        now += 1ms;
    }
    // One second at 100 MiB/s plus the 4 MiB burst, and at most one round
    // over (a round is charged once planned).
    BOOST_TEST(moved <= 108 * mib);
    BOOST_TEST(moved >= 96 * mib);
}

BOOST_AUTO_TEST_CASE(an_idle_budget_saves_no_more_than_its_burst) {
    kh::RebuildBudget b{100 * mib, 4 * mib};
    (void)b.wait(t0);
    b.charge(4 * mib, t0 + 10s);  // ten idle seconds saved only the burst
    b.charge(1 * mib, t0 + 10s);
    BOOST_TEST(b.wait(t0 + 10s).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
