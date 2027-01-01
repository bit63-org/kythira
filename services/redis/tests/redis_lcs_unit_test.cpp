// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_lcs_unit_test.cpp
/// @brief `LCS` (.kiro/specs/redis-general-data-types/ task 42,
///        Requirement 42.1): golden/redis/lcs_vectors.txt (Redis 7.4's own
///        answers, in RESP2 and RESP3, for seeded pairs of strings, absent
///        keys and hashes under every mix of LEN, IDX, MINMATCHLEN and
///        WITHMATCHLEN) replayed through evaluate_redis_lcs(), then the
///        documented example and the table-size refusal.

#define BOOST_TEST_MODULE redis_lcs_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_lcs.hpp>

#include <cstddef>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#ifndef KYTHIRA_REDIS_GOLDEN_DIR
#error "KYTHIRA_REDIS_GOLDEN_DIR must name services/redis/tests/golden/redis"
#endif

namespace {

using namespace kythira;

auto unhex(std::string_view h) -> std::string {
    std::string out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

auto tokens(const std::string& line) -> std::vector<std::string> {
    std::istringstream in(line);
    std::vector<std::string> out;
    for (std::string t; in >> t;) {
        out.push_back(t);
    }
    return out;
}

auto lcs(std::string_view a, std::string_view b, std::vector<std::string> options) -> std::string {
    return render_redis_reply(
        evaluate_redis_lcs(redis_lcs_operand{true, a}, redis_lcs_operand{true, b}, options), 3);
}

}  // namespace

BOOST_AUTO_TEST_CASE(answers_match_redis_7_4) {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/lcs_vectors.txt");
    BOOST_REQUIRE(in);
    std::string line;
    std::size_t cases = 0;
    std::size_t with_ranges = 0;
    std::vector<std::string> values;
    std::optional<redis_lcs_operand> operands[2];
    std::vector<std::string> options;
    std::string call;
    while (std::getline(in, line)) {
        if (line.starts_with("C ")) {
            const auto t = tokens(line.substr(2));
            BOOST_REQUIRE_GE(t.size(), 2U);
            values.assign(2, {});
            for (std::size_t i = 0; i < 2; ++i) {
                if (t[i] == "-") {
                    operands[i].reset();
                } else if (t[i] == "h") {
                    operands[i] = redis_lcs_operand{false, {}};
                } else {
                    BOOST_REQUIRE(t[i].starts_with("s:"));
                    values[i] = unhex(t[i].substr(2));
                    operands[i] = redis_lcs_operand{true, values[i]};
                }
            }
            options.clear();
            for (std::size_t i = 2; i < t.size(); ++i) {
                options.push_back(t[i] == "." ? std::string() : unhex(t[i]));
            }
            call = line;
            ++cases;
        } else if (line.starts_with("R2 ") || line.starts_with("R3 ")) {
            const int version = line[1] == '2' ? 2 : 3;
            const auto expected = unhex(line.substr(3));
            const auto reply = evaluate_redis_lcs(operands[0], operands[1], options);
            if (version == 2 && expected.starts_with("*4\r\n$7\r\nmatches\r\n") &&
                !expected.starts_with("*4\r\n$7\r\nmatches\r\n*0\r\n")) {
                ++with_ranges;
            }
            BOOST_TEST(render_redis_reply(reply, version) == expected,
                       call << " (RESP" << version << ")");
        }
    }
    BOOST_TEST(cases >= 3000U);
    // The ranges are what the walk decides, so many cases must have some.
    BOOST_TEST(with_ranges > 250U, with_ranges);
}

BOOST_AUTO_TEST_CASE(the_documented_example) {
    // Redis's LCS page: ohmytext and mynewtext.
    BOOST_TEST(lcs("ohmytext", "mynewtext", {}) == "$6\r\nmytext\r\n");
    BOOST_TEST(lcs("ohmytext", "mynewtext", {"LEN"}) == ":6\r\n");
    BOOST_TEST(lcs("ohmytext", "mynewtext", {"IDX", "MINMATCHLEN", "4", "WITHMATCHLEN"}) ==
               "%2\r\n$7\r\nmatches\r\n*1\r\n*3\r\n*2\r\n:4\r\n:7\r\n*2\r\n:5\r\n:8\r\n:4\r\n"
               "$3\r\nlen\r\n:6\r\n");
    BOOST_TEST(lcs("ohmytext", "mynewtext", {"LEN", "IDX"}) ==
               "-ERR If you want both the length and indexes, please just use IDX.\r\n");
    BOOST_TEST(lcs("a", "a", {"MINMATCHLEN"}) == "-ERR syntax error\r\n");
    BOOST_TEST(lcs("a", "a", {"MINMATCHLEN", "x"}) ==
               "-ERR value is not an integer or out of range\r\n");
}

BOOST_AUTO_TEST_CASE(another_type_and_absent_keys) {
    const std::vector<std::string> none;
    const std::vector<std::string> bogus{"BOGUS"};
    BOOST_TEST(render_redis_reply(evaluate_redis_lcs(std::nullopt, std::nullopt, none), 2) ==
               "$0\r\n\r\n");
    BOOST_TEST(render_redis_reply(evaluate_redis_lcs(redis_lcs_operand{false, {}},
                                                     redis_lcs_operand{true, "abc"}, bogus),
                                  2) == "-ERR The specified keys must contain string values\r\n");
}

BOOST_AUTO_TEST_CASE(a_table_past_proto_max_bulk_len_is_refused) {
    // (alen+1)(blen+1) cells of 4 bytes past 512 MiB: refused before any
    // table is built, as Redis does.
    const std::string a(12000, 'a');
    const std::string b(12000, 'b');
    BOOST_TEST(lcs(a, b, {"LEN"}) ==
               "-ERR Insufficient memory, transient memory for LCS exceeds proto-max-bulk-len\r\n");
}
