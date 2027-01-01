// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_sort_unit_test.cpp
/// @brief `SORT` and `SORT_RO` (.kiro/specs/redis-general-data-types/
///        task 42, Requirement 42.2): golden/redis/sort_vectors.txt (Redis
///        7.4's own answers, in RESP2 and RESP3, for seeded lists, sets and
///        sorted sets with weight and hash keys under every mix of BY,
///        LIMIT, GET, ASC, DESC, ALPHA and STORE, with the list STORE
///        wrote) replayed through parse_redis_sort() and
///        evaluate_redis_sort(), then the ACL refusal, the script rules and
///        the STORE key Redis's sortGetKeys finds.

#define BOOST_TEST_MODULE redis_sort_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_sort.hpp>

#include <algorithm>
#include <cstddef>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#ifndef KYTHIRA_REDIS_GOLDEN_DIR
#error "KYTHIRA_REDIS_GOLDEN_DIR must name services/redis/tests/golden/redis"
#endif

namespace {

using namespace kythira;

auto unhex(std::string_view h) -> std::string {
    std::string out;
    if (h == ".") {
        return out;
    }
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

/// One recorded case: the source, the pattern keys and the command.
struct sort_case {
    std::string _kind;
    redis_sort_source _source;
    std::map<std::string, std::string> _strings;
    std::map<std::string, std::map<std::string, std::string>> _hashes;
    std::vector<std::string> _argv;

    [[nodiscard]] auto lookup() const -> redis_sort_lookup {
        return
            [this](const std::string& key, const std::string* field) -> std::optional<std::string> {
                if (field != nullptr) {
                    const auto h = _hashes.find(key);
                    if (h == _hashes.end()) {
                        return std::nullopt;
                    }
                    const auto f = h->second.find(*field);
                    return f == h->second.end() ? std::nullopt : std::optional(f->second);
                }
                const auto s = _strings.find(key);
                return s == _strings.end() ? std::nullopt : std::optional(s->second);
            };
    }

    /// The reply, and the list a STORE leaves (`nullopt`: none).
    [[nodiscard]] auto run() const
        -> std::pair<redis_reply, std::optional<std::vector<std::string>>> {
        const bool readonly = _argv[0] == "SORT_RO";
        auto parsed = parse_redis_sort(_argv, readonly, true);
        if (auto* error = std::get_if<redis_reply>(&parsed)) {
            return {*error, std::nullopt};
        }
        const auto& q = std::get<redis_sort_query>(parsed);
        if (_kind == "string") {
            return {redis_reply::error(
                        "WRONGTYPE Operation against a key holding the wrong kind of value"),
                    std::nullopt};
        }
        auto result = evaluate_redis_sort(q, _source, false, lookup());
        if (result._error || !q._store) {
            return {redis_sort_reply(result), std::nullopt};
        }
        auto args = redis_sort_store_args(*q._store, result, 0, 0);
        std::vector<std::string> stored(args.begin() + 3, args.end());
        auto reply = redis_reply::integer(static_cast<std::int64_t>(stored.size()));
        if (stored.empty()) {
            return {reply, std::nullopt};
        }
        return {reply, std::move(stored)};
    }
};

auto bulk_array(const std::vector<std::string>& items) -> std::string {
    std::vector<redis_reply> out;
    out.reserve(items.size());
    for (const auto& i : items) {
        out.push_back(redis_reply::bulk(i));
    }
    return render_redis_reply(redis_reply::array(std::move(out)), 2);
}

auto query(std::vector<std::string> argv, bool full_key_access = true) -> redis_reply {
    auto parsed = parse_redis_sort(argv, argv[0] == "SORT_RO", full_key_access);
    if (auto* error = std::get_if<redis_reply>(&parsed)) {
        return *error;
    }
    return redis_reply::simple("OK");
}

}  // namespace

BOOST_AUTO_TEST_CASE(answers_match_redis_7_4) {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/sort_vectors.txt");
    BOOST_REQUIRE(in);
    std::string line;
    std::size_t cases = 0;
    std::size_t stores = 0;
    std::size_t sorted_replies = 0;
    sort_case c;
    std::string call;
    std::optional<std::vector<std::string>> stored;
    while (std::getline(in, line)) {
        if (line.starts_with("K ")) {
            const auto t = tokens(line.substr(2));
            BOOST_REQUIRE(!t.empty());
            c = sort_case{};
            c._kind = t[0];
            std::vector<std::string> elements;
            std::vector<redis_zset_entry> zset;
            for (std::size_t i = 1; i < t.size(); ++i) {
                if (c._kind == "zset") {
                    const auto colon = t[i].find(':');
                    zset.push_back(
                        {std::stod(t[i].substr(0, colon)), unhex(t[i].substr(colon + 1))});
                } else {
                    elements.push_back(unhex(t[i]));
                }
            }
            if (c._kind == "list") {
                c._source._kind = redis_sort_source_kind::list;
            } else if (c._kind == "set") {
                // A set's members in Kythira's order: sorted, once each.
                c._source._kind = redis_sort_source_kind::set;
                std::ranges::sort(elements);
                elements.erase(std::ranges::unique(elements).begin(), elements.end());
            } else if (c._kind == "zset") {
                c._source._kind = redis_sort_source_kind::zset;
                std::ranges::sort(zset, [](const auto& x, const auto& y) {
                    return redis_zset_less(x._score, x._member, y._score, y._member);
                });
                for (auto& z : zset) {
                    elements.push_back(std::move(z._member));
                }
            }
            if (elements.empty()) {
                c._source._kind = redis_sort_source_kind::none;
            }
            c._source._elements = std::move(elements);
        } else if (line.starts_with("W ")) {
            const auto t = tokens(line.substr(2));
            BOOST_REQUIRE_EQUAL(t.size(), 2U);
            c._strings["w_" + unhex(t[0])] = unhex(t[1]);
        } else if (line.starts_with("H ")) {
            const auto t = tokens(line.substr(2));
            BOOST_REQUIRE_EQUAL(t.size(), 3U);
            c._hashes["h_" + unhex(t[0])][unhex(t[1])] = unhex(t[2]);
        } else if (line.starts_with("C ")) {
            c._argv.clear();
            for (const auto& t : tokens(line.substr(2))) {
                c._argv.push_back(unhex(t));
            }
            call = line;
            ++cases;
        } else if (line.starts_with("R2 ") || line.starts_with("R3 ")) {
            const int version = line[1] == '2' ? 2 : 3;
            const auto expected = unhex(line.substr(3));
            auto [reply, list] = c.run();
            stored = std::move(list);
            if (version == 2 && expected.starts_with("*") && expected.size() > 12) {
                ++sorted_replies;
            }
            BOOST_TEST(render_redis_reply(reply, version) == expected,
                       call << " (RESP" << version << ")");
        } else if (line.starts_with("S ")) {
            ++stores;
            BOOST_TEST(
                bulk_array(stored.value_or(std::vector<std::string>{})) == unhex(line.substr(2)),
                call << " (stored)");
        } else if (line.starts_with("T ")) {
            BOOST_TEST(unhex(line.substr(2)) == (stored ? "+list\r\n" : "+none\r\n"),
                       call << " (stored type)");
        }
    }
    BOOST_TEST(cases >= 1500U);
    BOOST_TEST(stores > 150U, stores);
    BOOST_TEST(sorted_replies > 400U, sorted_replies);
}

BOOST_AUTO_TEST_CASE(patterns_need_access_to_every_key) {
    const std::string by = "ERR BY option of SORT denied due to insufficient ACL permissions.";
    const std::string get = "ERR GET option of SORT denied due to insufficient ACL permissions.";
    BOOST_TEST(query({"SORT", "k", "BY", "w_*"}, false)._text == by);
    // Even GET #, which names no other key, as Redis refuses it.
    BOOST_TEST(query({"SORT", "k", "GET", "#"}, false)._text == get);
    BOOST_TEST(query({"SORT_RO", "k", "GET", "w_*"}, false)._text == get);
    // A constant BY names no key, so any user may give one.
    BOOST_TEST(query({"SORT", "k", "BY", "nosort"}, false)._text == "OK");
    BOOST_TEST(query({"SORT", "k", "BY", "w_*"}, true)._text == "OK");
    // SORT_RO has no STORE.
    BOOST_TEST(query({"SORT_RO", "k", "STORE", "d"})._text == "ERR syntax error");
}

BOOST_AUTO_TEST_CASE(a_script_sorts_a_set_it_may_not_leave_unsorted) {
    redis_sort_source source{redis_sort_source_kind::set, {"b", "c", "a"}};
    auto parsed =
        parse_redis_sort(std::vector<std::string>{"SORT", "k", "BY", "nosort"}, false, true);
    const auto& q = std::get<redis_sort_query>(parsed);
    const auto none = [](const std::string&, const std::string*) -> std::optional<std::string> {
        return std::nullopt;
    };
    BOOST_TEST(render_redis_reply(redis_sort_reply(evaluate_redis_sort(q, source, true, none)),
                                  2) == "*3\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n");
}

BOOST_AUTO_TEST_CASE(the_store_key_is_found_as_redis_finds_it) {
    // -1 for no STORE key.
    const auto at = [](std::vector<std::string> argv) -> long {
        const auto k = redis_sort_store_key(argv);
        return k ? static_cast<long>(*k) : -1;
    };
    BOOST_TEST(at({"SORT", "k"}) == -1);
    BOOST_TEST(at({"SORT", "k", "STORE", "d"}) == 3);
    BOOST_TEST(at({"SORT", "k", "STORE", "d", "STORE", "e"}) == 5);
    // GET's and BY's pattern and LIMIT's numbers are stepped over.
    BOOST_TEST(at({"SORT", "k", "GET", "store", "BY", "store"}) == -1);
    BOOST_TEST(at({"SORT", "k", "LIMIT", "store", "store", "STORE", "d"}) == 6);
    BOOST_TEST(at({"SORT", "k", "STORE"}) == -1);
}

BOOST_AUTO_TEST_CASE(a_value_past_a_double_is_not_a_score) {
    // Redis reads ERANGE from a stale errno; here each value is read on
    // its own, so only the value past the range fails.
    const auto none = [](const std::string&, const std::string*) -> std::optional<std::string> {
        return std::nullopt;
    };
    const auto sort = [&](std::vector<std::string> elements) {
        auto parsed = parse_redis_sort(std::vector<std::string>{"SORT", "k"}, false, true);
        redis_sort_source source{redis_sort_source_kind::list, std::move(elements)};
        return render_redis_reply(redis_sort_reply(evaluate_redis_sort(
                                      std::get<redis_sort_query>(parsed), source, false, none)),
                                  2);
    };
    const std::string refused = "-ERR One or more scores can't be converted into double\r\n";
    BOOST_TEST(sort({"1", "1e400"}) == refused);
    BOOST_TEST(sort({"1", "nan"}) == refused);
    BOOST_TEST(sort({"2", " 1"}) == "*2\r\n$2\r\n 1\r\n$1\r\n2\r\n");
}
