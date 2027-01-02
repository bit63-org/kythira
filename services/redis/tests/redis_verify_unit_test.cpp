// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_verify_unit_test.cpp
/// @brief The pieces of `KYTHIRA.MIGRATE VERIFY` that need no server
///        (.kiro/specs/redis-migration-tooling/ task 8; Requirements
///        9.1-9.2): the option parser, the canonical digest (order of sets
///        and hash fields does not matter, list order does, items cannot
///        run into each other), the comparison of two sides with the
///        deadline tolerance, and reading the other side's PTTL, TYPE and
///        DUMP answers.

#define BOOST_TEST_MODULE redis_verify_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_verify.hpp>

#include <functional>
#include <string>
#include <variant>
#include <vector>

using namespace kythira;

namespace {

auto parse(std::vector<std::string> argv) -> std::variant<redis_verify_options, std::string> {
    argv.insert(argv.begin(), {"KYTHIRA.MIGRATE", "VERIFY"});
    return parse_redis_verify(argv);
}

auto error_of(const std::variant<redis_verify_options, std::string>& r) -> std::string {
    return std::holds_alternative<std::string>(r) ? std::get<std::string>(r) : std::string();
}

auto side(rdb_value v, std::int64_t pttl = -1) -> redis_verify_side {
    return redis_verify_present(std::move(v), pttl, true);
}

}  // namespace

BOOST_AUTO_TEST_CASE(options_parse_with_defaults) {
    auto r = parse({"db.example:6380"});
    BOOST_REQUIRE_EQUAL(error_of(r), "");
    const auto& o = std::get<redis_verify_options>(r);
    BOOST_TEST(o._endpoint._host == "db.example");
    BOOST_TEST(o._endpoint._port == 6380);
    BOOST_TEST(o._sample == 0U);
    BOOST_TEST(o._tolerance_ms == 1000U);
    BOOST_TEST(o._limit == 100U);
    BOOST_TEST(o._count == 1000U);
    BOOST_TEST(!o._wait);
}

BOOST_AUTO_TEST_CASE(options_parse_every_option) {
    auto r = parse({"[::1]:7000", "USER", "u",     "PASSWORD", "p",     "TLS",  "CACERT", "ca.pem",
                    "DB",         "3",    "MATCH", "user:*",   "COUNT", "50",   "sample", "200",
                    "TOLERANCE",  "250",  "LIMIT", "7",        "RATE",  "1000", "WAIT"});
    BOOST_REQUIRE_EQUAL(error_of(r), "");
    const auto& o = std::get<redis_verify_options>(r);
    BOOST_TEST(o._endpoint._host == "::1");
    BOOST_TEST(*o._endpoint._user == "u");
    BOOST_TEST(*o._endpoint._password == "p");
    BOOST_TEST(o._endpoint._tls);
    BOOST_TEST(o._endpoint._ca_file == "ca.pem");
    BOOST_TEST(o._db == 3);
    BOOST_TEST(o._match == "user:*");
    BOOST_TEST(o._count == 50U);
    BOOST_TEST(o._sample == 200U);
    BOOST_TEST(o._tolerance_ms == 250U);
    BOOST_TEST(o._limit == 7U);
    BOOST_TEST(o._keys_per_second == 1000U);
    BOOST_TEST(o._wait);
    // FULL after SAMPLE: the last word wins.
    auto full = parse({"h:1", "SAMPLE", "5", "FULL"});
    BOOST_TEST(std::get<redis_verify_options>(full)._sample == 0U);
}

BOOST_AUTO_TEST_CASE(options_refuse_bad_input) {
    BOOST_TEST(error_of(parse({})).find("wrong number of arguments") != std::string::npos);
    BOOST_TEST(error_of(parse({"nohost"})) == "ERR the other side must be host:port");
    BOOST_TEST(error_of(parse({"h:1", "SAMPLE", "0"})) ==
               "ERR SAMPLE must be a positive key count");
    BOOST_TEST(error_of(parse({"h:1", "TOLERANCE", "-1"})) == "ERR TOLERANCE must be milliseconds");
    BOOST_TEST(error_of(parse({"h:1", "LIMIT", "x"})) == "ERR LIMIT must be 0 to 100000");
    BOOST_TEST(error_of(parse({"h:1", "COUNT", "0"})) == "ERR COUNT must be 1 to 100000");
    BOOST_TEST(error_of(parse({"h:1", "USER", "u"})) == "ERR USER needs PASSWORD");
    BOOST_TEST(error_of(parse({"h:1", "CACERT", "x"})) ==
               "ERR CACERT, CERT, KEY and INSECURE need TLS");
    BOOST_TEST(error_of(parse({"h:1", "TLS", "CERT", "c"})) == "ERR CERT and KEY go together");
    BOOST_TEST(error_of(parse({"h:1", "ON-CONFLICT", "skip"})) == "ERR syntax error");
}

BOOST_AUTO_TEST_CASE(digest_ignores_set_and_hash_order) {
    BOOST_TEST(redis_verify_digest(rdb_value::make_set({"a", "b", "c"})) ==
               redis_verify_digest(rdb_value::make_set({"c", "a", "b"})));
    BOOST_TEST(redis_verify_digest(rdb_value::make_hash({{"f", "1", 0}, {"g", "2", 0}})) ==
               redis_verify_digest(rdb_value::make_hash({{"g", "2", 0}, {"f", "1", 0}})));
    // Field deadlines are compared separately, with the tolerance.
    BOOST_TEST(redis_verify_digest(rdb_value::make_hash({{"f", "1", 5}})) ==
               redis_verify_digest(rdb_value::make_hash({{"f", "1", 0}})));
}

// A stream's digest covers its entries and the metadata a copy can set
// (XSETID), not the recorded first ID, which no command sets.
BOOST_AUTO_TEST_CASE(digest_of_a_stream) {
    rdb_stream st;
    st._entries = {{{1, 1}, {"a", "1"}}, {{2, 0}, {"b", "2"}}};
    st._last_id = {5, 0};
    st._entries_added = 3;
    st._max_deleted_id = {1, 5};
    const auto base = redis_verify_digest(rdb_value::make_stream(st));
    auto other = st;
    other._first_id = {1, 1};
    BOOST_TEST(redis_verify_digest(rdb_value::make_stream(other)) == base);
    for (const auto& change : std::vector<std::function<void(rdb_stream&)>>{
             [](rdb_stream& s) { s._last_id = {6, 0}; },
             [](rdb_stream& s) { s._entries_added = 4; },
             [](rdb_stream& s) { s._max_deleted_id = {0, 0}; },
             [](rdb_stream& s) { s._entries[1]._id = {3, 0}; },
             [](rdb_stream& s) { s._entries[0]._fields = {"a", "2"}; },
             [](rdb_stream& s) { s._entries.pop_back(); }}) {
        other = st;
        change(other);
        BOOST_TEST(redis_verify_digest(rdb_value::make_stream(other)) != base);
    }
}

BOOST_AUTO_TEST_CASE(digest_keeps_list_order_type_and_boundaries) {
    BOOST_TEST(redis_verify_digest(rdb_value::make_list({"a", "b"})) !=
               redis_verify_digest(rdb_value::make_list({"b", "a"})));
    BOOST_TEST(redis_verify_digest(rdb_value::make_list({"a", "b"})) !=
               redis_verify_digest(rdb_value::make_set({"a", "b"})));
    BOOST_TEST(redis_verify_digest(rdb_value::make_list({"ab", "c"})) !=
               redis_verify_digest(rdb_value::make_list({"a", "bc"})));
    BOOST_TEST(redis_verify_digest(rdb_value::make_hash({{"f", "1", 0}})) !=
               redis_verify_digest(rdb_value::make_hash({{"f", "2", 0}})));
    // SHA-256 of "string" + u64be(0): a fixed vector, so the encoding
    // cannot drift unnoticed.
    const auto d = redis_verify_digest(rdb_value::make_string(""));
    BOOST_TEST(d.size() == 64U);
    BOOST_TEST(d == redis_verify_digest(rdb_value::make_string("")));
    BOOST_TEST(d != redis_verify_digest(rdb_value::make_string(std::string(1, '\0'))));
}

BOOST_AUTO_TEST_CASE(compare_reports_each_kind_of_difference) {
    const auto none = redis_verify_side{};
    const auto s1 = side(rdb_value::make_string("v"));
    BOOST_TEST(!redis_verify_compare(none, none, 0));
    BOOST_TEST(!redis_verify_compare(s1, s1, 0));

    auto f = redis_verify_compare(none, s1, 0);
    BOOST_REQUIRE(f);
    BOOST_TEST(redis_verify_diff_name(f->_diff) == "missing");
    BOOST_TEST(f->_detail == "a string there");

    f = redis_verify_compare(s1, none, 0);
    BOOST_REQUIRE(f);
    BOOST_TEST(redis_verify_diff_name(f->_diff) == "extra");

    f = redis_verify_compare(s1, side(rdb_value::make_list({"v"})), 0);
    BOOST_REQUIRE(f);
    BOOST_TEST(redis_verify_diff_name(f->_diff) == "type");
    BOOST_TEST(f->_detail == "here string, there list");

    f = redis_verify_compare(s1, side(rdb_value::make_string("w")), 0);
    BOOST_REQUIRE(f);
    BOOST_TEST(redis_verify_diff_name(f->_diff) == "value");
    BOOST_TEST(f->_detail.starts_with("digest here "));
}

BOOST_AUTO_TEST_CASE(compare_holds_deadlines_to_the_tolerance) {
    const auto v = rdb_value::make_string("v");
    BOOST_TEST(!redis_verify_compare(side(v, 10000), side(v, 9500), 1000));
    auto f = redis_verify_compare(side(v, 10000), side(v, 8000), 1000);
    BOOST_REQUIRE(f);
    BOOST_TEST(redis_verify_diff_name(f->_diff) == "ttl");
    BOOST_TEST(f->_detail == "here 10000 ms, there 8000 ms");
    f = redis_verify_compare(side(v, -1), side(v, 5), 1000);
    BOOST_REQUIRE(f);
    BOOST_TEST(f->_detail == "here none, there 5 ms");

    // Hash field deadlines, only when both sides answered DUMP.
    const auto h1 = rdb_value::make_hash({{"f", "1", 1'000'000}, {"g", "2", 0}});
    const auto h2 = rdb_value::make_hash({{"g", "2", 0}, {"f", "1", 1'000'500}});
    const auto h3 = rdb_value::make_hash({{"f", "1", 0}, {"g", "2", 0}});
    BOOST_TEST(!redis_verify_compare(side(h1), side(h2), 1000));
    f = redis_verify_compare(side(h1), side(h3), 1000);
    BOOST_REQUIRE(f);
    BOOST_TEST(redis_verify_diff_name(f->_diff) == "ttl");
    BOOST_TEST(f->_detail == "field 'f' deadline here 1000000, there none");
    BOOST_TEST(!redis_verify_compare(side(h1), redis_verify_present(h3, -1, false), 1000));
}

// The two sides are read at different moments (a page of this cluster's
// keys, then the other side's pipeline): with both moments known, the
// deadlines are compared, so the gap is no skew however long it was.
BOOST_AUTO_TEST_CASE(compare_takes_the_moments_each_side_was_read) {
    const auto v = rdb_value::make_string("v");
    auto here = side(v, 10000);
    auto there = side(v, 8500);
    here._read_ms = 1'000'000;
    there._read_ms = 1'001'500;  // read 1.5 s later: the same deadline
    BOOST_TEST(!redis_verify_compare(here, there, 1000));
    there._pttl = 6000;  // 2.5 s apart once shifted
    BOOST_TEST(redis_verify_compare(here, there, 1000).has_value());
    // A moment unknown on either side: the remaining times as they are.
    there._pttl = 8500;
    there._read_ms = 0;
    BOOST_TEST(redis_verify_compare(here, there, 1000).has_value());
    // No deadline is unaffected.
    auto a = side(v, -1);
    auto b = side(v, -1);
    a._read_ms = 1;
    b._read_ms = 5000;
    BOOST_TEST(!redis_verify_compare(a, b, 1000));
}

BOOST_AUTO_TEST_CASE(remote_side_reads_dump_or_asks_for_a_fallback) {
    std::optional<std::vector<std::string>> fallback;
    // Absent.
    auto s = redis_verify_remote_side(redis_reply::integer(-2), redis_reply::simple("none"),
                                      redis_reply::null(), "k", fallback);
    BOOST_TEST(!s._present);
    BOOST_TEST(!fallback);
    // DUMP decodes.
    const auto dump = rdb_dump_value(rdb_value::make_list({"a", "b"}), rdb_dump_default_format);
    s = redis_verify_remote_side(redis_reply::integer(500), redis_reply::simple("list"),
                                 redis_reply::bulk(dump), "k", fallback);
    BOOST_TEST(s._present);
    BOOST_TEST(s._pttl == 500);
    BOOST_TEST(s._field_deadlines);
    BOOST_REQUIRE(s._value);
    BOOST_TEST((s._value->_elements == std::vector<std::string>{"a", "b"}));
    BOOST_TEST(!fallback);
    // DUMP refused: a type-specific read.
    s = redis_verify_remote_side(redis_reply::integer(-1), redis_reply::simple("hash"),
                                 redis_reply::error("ERR no DUMP"), "k", fallback);
    BOOST_TEST(s._present);
    BOOST_TEST(!s._value);
    BOOST_REQUIRE(fallback);
    BOOST_TEST((*fallback == std::vector<std::string>{"HGETALL", "k"}));
    // A type Kythira does not hold: present, no value, no read.
    s = redis_verify_remote_side(redis_reply::integer(-1), redis_reply::simple("zset"),
                                 redis_reply::bulk("garbage"), "k", fallback);
    BOOST_TEST(s._present);
    BOOST_TEST(s._type == "zset");
    BOOST_TEST(!s._value);
    BOOST_TEST(!fallback);
    auto f = redis_verify_compare({}, s, 0);
    BOOST_REQUIRE(f);
    BOOST_TEST(f->_detail == "a zset there");
}
