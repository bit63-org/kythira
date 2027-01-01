// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_config_unit_test.cpp
/// @brief CONFIG's parameter table and value rules (.kiro/specs/
///        redis-general-data-types/ task 45, Requirement 45.1): every
///        CONFIG SET answer recorded from Redis 7.4 (golden/redis/
///        config_vectors.txt, tools/generate_config_vectors.py) through
///        redis_config::check, the table's shape, and name lookup.

#define BOOST_TEST_MODULE redis_config_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_config_params.hpp>
#include <kythira/redis/redis_config_types.hpp>

#include <fstream>
#include <set>
#include <string>

#ifndef KYTHIRA_REDIS_GOLDEN_DIR
#error "KYTHIRA_REDIS_GOLDEN_DIR must name services/redis/tests/golden/redis"
#endif

namespace {

using namespace kythira;

auto answer(const redis_config::checked& c) -> std::string {
    return c._value ? "OK " + *c._value : "ERR " + c._error;
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_recorded_answer_matches_redis) {
    std::ifstream in(KYTHIRA_REDIS_GOLDEN_DIR "/config_vectors.txt");
    BOOST_REQUIRE(in);
    std::string line;
    std::size_t cases = 0;
    std::size_t wrong = 0;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') {
            continue;
        }
        const auto t1 = line.find('\t');
        const auto t2 = line.find('\t', t1 + 1);
        BOOST_REQUIRE(t1 != std::string::npos && t2 != std::string::npos);
        const auto name = line.substr(0, t1);
        const auto value = line.substr(t1 + 1, t2 - t1 - 1);
        const auto expected = line.substr(t2 + 1);
        const auto* p = redis_config::find(k_redis_config_params, name);
        BOOST_REQUIRE_MESSAGE(p != nullptr, name);
        const auto got = answer(redis_config::check(*p, value, p->_default));
        ++cases;
        if (got != expected) {
            ++wrong;
            BOOST_ERROR(name << " '" << value << "': got '" << got << "', Redis '" << expected
                             << "'");
        }
    }
    BOOST_TEST_MESSAGE(cases << " cases, " << wrong << " differ");
    BOOST_CHECK_GT(cases, 2000U);
}

BOOST_AUTO_TEST_CASE(defaults_pass_their_own_rules) {
    // A default is what a fresh Redis prints, so checking it must give it
    // back unchanged: otherwise CONFIG GET and a SET of the same text
    // would disagree.
    for (const auto& p : k_redis_config_params) {
        if (p._name == "hz" || p._type == redis_config_type::string) {
            continue;
        }
        const auto c = redis_config::check(p, std::string(p._default), p._default);
        BOOST_CHECK_MESSAGE(c._value && *c._value == p._default,
                            p._name << ": " << answer(c) << " for '" << p._default << "'");
    }
}

BOOST_AUTO_TEST_CASE(names_and_aliases_are_unique_and_found_in_any_case) {
    std::set<std::string> seen;
    for (const auto& p : k_redis_config_params) {
        BOOST_CHECK(seen.insert(std::string(p._name)).second);
        if (!p._alias.empty()) {
            BOOST_CHECK(seen.insert(std::string(p._alias)).second);
        }
    }
    BOOST_CHECK_EQUAL(k_redis_config_params.size(), 188U);
    const auto* p = redis_config::find(k_redis_config_params, "HASH-MAX-ZIPLIST-entries");
    BOOST_REQUIRE(p != nullptr);
    BOOST_CHECK_EQUAL(p->_name, "hash-max-listpack-entries");
    BOOST_CHECK(redis_config::find(k_redis_config_params, "no-such-thing") == nullptr);
    const auto* policy = redis_config::find(k_redis_config_params, "maxmemory-policy");
    BOOST_REQUIRE(policy != nullptr);
    BOOST_CHECK(policy->_class == redis_config_class::emulated);
    const auto* port = redis_config::find(k_redis_config_params, "port");
    BOOST_REQUIRE(port != nullptr);
    BOOST_CHECK(!port->_settable);
}

BOOST_AUTO_TEST_CASE(split_follows_sdssplitlen) {
    using redis_config::detail::split_spaces;
    BOOST_CHECK(split_spaces("").empty());
    BOOST_CHECK_EQUAL(split_spaces("a  b").size(), 3U);
    BOOST_CHECK_EQUAL(split_spaces(" ").size(), 2U);
}
