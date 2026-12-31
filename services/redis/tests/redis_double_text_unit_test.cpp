// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_double_text_unit_test.cpp
/// @brief Scores print as Redis prints them (.kiro/specs/redis-general-
///        data-types/ task 37, Requirement 38): redis_double_text against
///        golden/redis/double_text.txt (Redis 7.4's own ZSCORE answers) and
///        the cases where Redis's Grisu2 is not the shortest text.

#define BOOST_TEST_MODULE redis_double_text_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_double_text.hpp>

#include <bit>
#include <cstdint>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>

#ifndef KYTHIRA_REDIS_GOLDEN_DIR
#error "KYTHIRA_REDIS_GOLDEN_DIR must name services/redis/tests/golden/redis"
#endif

using kythira::redis_double_text;

BOOST_AUTO_TEST_CASE(special_values_and_integers) {
    const double inf = std::numeric_limits<double>::infinity();
    BOOST_CHECK_EQUAL(redis_double_text(inf), "inf");
    BOOST_CHECK_EQUAL(redis_double_text(-inf), "-inf");
    BOOST_CHECK_EQUAL(redis_double_text(0.0), "0");
    BOOST_CHECK_EQUAL(redis_double_text(-0.0), "-0");
    BOOST_CHECK_EQUAL(redis_double_text(42.0), "42");
    BOOST_CHECK_EQUAL(redis_double_text(-7.0), "-7");
    BOOST_CHECK_EQUAL(redis_double_text(1.5), "1.5");
    BOOST_CHECK_EQUAL(redis_double_text(0.1), "0.1");
    // Integral values print as integers up to LLONG_MAX / 2, and in
    // fpconv's layout beyond.
    BOOST_CHECK_EQUAL(redis_double_text(4611686018427387904.0), "4611686018427387904");
    BOOST_CHECK_EQUAL(redis_double_text(1e21), "1e+21");
    BOOST_CHECK_EQUAL(redis_double_text(1.5e-7), "1.5e-7");
    BOOST_CHECK_EQUAL(redis_double_text(0.000001), "0.000001");
}

BOOST_AUTO_TEST_CASE(matches_redis_7_4_on_the_golden_sample) {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/double_text.txt");
    BOOST_REQUIRE(in.good());
    std::string line;
    std::size_t checked = 0;
    while (std::getline(in, line)) {
        if (line.empty() || line.front() == '#') {
            continue;
        }
        std::istringstream fields(line);
        std::uint64_t bits = 0;
        std::string expected;
        fields >> bits >> expected;
        const auto v = std::bit_cast<double>(bits);
        BOOST_CHECK_MESSAGE(redis_double_text(v) == expected, "bits " << bits << ": got "
                                                                      << redis_double_text(v)
                                                                      << ", Redis " << expected);
        // The text reads back to the same double, shortest or not.
        BOOST_CHECK(std::strtod(expected.c_str(), nullptr) == v);
        ++checked;
    }
    BOOST_CHECK_GE(checked, 1000U);
}
