// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_geo_unit_test.cpp
/// @brief Geo over sorted sets (.kiro/specs/redis-general-data-types/
///        task 38, Requirement 39): geohash scores, distances, the
///        nine-box search, argument errors and replies, and the explicit
///        store record apply() runs.
///
/// Each expected answer was taken from Redis 7.4 (redis:7.4 image) given
/// the same commands. Beyond these, the search was compared with Redis
/// 7.4 on 9,900 random searches over three 400-point sets; the only
/// differences were the order of members at exactly the same distance
/// after COUNT (Redis's partial quicksort), which the docs list under D12.

#define BOOST_TEST_MODULE redis_geo_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_geo.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_zset_exec.hpp>

#include <algorithm>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace {

using namespace kythira;
namespace geo = kythira::redis_geo;

/// The ZADD arguments GEOADD builds, as members and scores.
auto geoadd(std::vector<std::string> argv) -> std::vector<redis_zset_entry> {
    auto z = geo::zadd_argv_of_geoadd(argv);
    BOOST_REQUIRE(std::holds_alternative<std::vector<std::string>>(z));
    const auto& v = std::get<std::vector<std::string>>(z);
    std::vector<redis_zset_entry> out;
    std::size_t at = 2;
    while (at < v.size() && (v[at] == "NX" || v[at] == "XX" || v[at] == "CH")) {
        ++at;
    }
    for (; at + 1 < v.size(); at += 2) {
        out.push_back({std::stod(v[at]), v[at + 1]});
    }
    return out;
}

auto zset_of(std::vector<redis_zset_entry> entries) -> redis_zset {
    std::ranges::sort(entries, [](const redis_zset_entry& x, const redis_zset_entry& y) {
        return redis_zset_less(x._score, x._member, y._score, y._member);
    });
    return redis_zset::from_sorted(std::move(entries));
}

/// Palermo, Catania and Agrigento, as Redis's GEOADD documentation adds
/// them (Catania moved once, as the recorded session did).
auto sicily() -> redis_zset {
    return zset_of(geoadd({"GEOADD", "Sicily", "13.361389", "38.115556", "Palermo", "15.087269",
                           "37.502669", "Catania", "13.583333", "37.316667", "Agrigento"}));
}

auto resp(const redis_reply& r, int version = 2) -> std::string {
    return render_redis_reply(r, version);
}

/// A search's reply, or its error, as Redis would send it.
auto search(geo::search_form form, std::vector<std::string> argv, const redis_zset* z,
            int version = 2) -> std::string {
    auto q = geo::parse_query(form, argv, z);
    if (auto* e = std::get_if<redis_reply>(&q)) {
        return resp(*e, version);
    }
    const auto& query = std::get<geo::query>(q);
    if (z == nullptr) {
        return resp(redis_reply::array({}), version);
    }
    return resp(geo::search_reply(query, geo::run_query(*z, query)), version);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(scores)

BOOST_AUTO_TEST_CASE(geoadd_scores_are_redis_geohashes) {
    const auto e = geoadd(
        {"GEOADD", "k", "13.361389", "38.115556", "Palermo", "15.087269", "37.502669", "Catania"});
    BOOST_REQUIRE_EQUAL(e.size(), 2U);
    BOOST_TEST(e[0]._score == 3479099956230698.0);
    BOOST_TEST(e[1]._score == 3479447370796909.0);
    // The corners and the origin (-0 is 0).
    const auto c = geoadd({"GEOADD", "pts", "-180", "85.05112878", "a", "180", "-85.05112878", "b",
                           "0", "0", "c", "-0", "-0", "d"});
    BOOST_TEST(c[0]._score == 4503599627370496.0);
    BOOST_TEST(c[1]._score == 9007199254740992.0);
    BOOST_TEST(c[2]._score == 3377699720527872.0);
    BOOST_TEST(c[3]._score == 3377699720527872.0);
}

BOOST_AUTO_TEST_CASE(geoadd_errors_are_redis_errors) {
    const auto err = [](std::vector<std::string> argv) {
        auto z = geo::zadd_argv_of_geoadd(argv);
        return std::holds_alternative<redis_reply>(z) ? std::get<redis_reply>(z)._text
                                                      : std::string("(accepted)");
    };
    BOOST_TEST(err({"GEOADD", "k", "200", "10", "x"}) ==
               "ERR invalid longitude,latitude pair 200.000000,10.000000");
    BOOST_TEST(err({"GEOADD", "k", "10", "86", "x"}) ==
               "ERR invalid longitude,latitude pair 10.000000,86.000000");
    BOOST_TEST(err({"GEOADD", "k", "abc", "10", "x"}) == "ERR value is not a valid float");
    BOOST_TEST(err({"GEOADD", "k", "NX", "XX", "10", "10", "x"}) == "ERR syntax error");
    BOOST_TEST(err({"GEOADD", "k", "CH", "10", "10"}) == "ERR syntax error");
    // The options pass through to ZADD.
    auto z = geo::zadd_argv_of_geoadd(
        std::vector<std::string>{"GEOADD", "k", "xx", "ch", "15", "37", "Catania"});
    BOOST_REQUIRE(std::holds_alternative<std::vector<std::string>>(z));
    const auto& v = std::get<std::vector<std::string>>(z);
    BOOST_TEST((std::vector<std::string>(v.begin(), v.begin() + 4) ==
                std::vector<std::string>{"ZADD", "k", "XX", "CH"}));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(reads)

BOOST_AUTO_TEST_CASE(geopos_geohash_and_geodist) {
    const auto z = sicily();
    const std::vector<std::string> members{"Palermo", "Catania", "Nope"};
    BOOST_TEST(resp(geo::geopos_reply(&z, members)) ==
               "*3\r\n*2\r\n$20\r\n13.36138933897018433\r\n$20\r\n38.11555639549629859\r\n"
               "*2\r\n$20\r\n15.08726745843887329\r\n$20\r\n37.50266842333162032\r\n*-1\r\n");
    BOOST_TEST(resp(geo::geopos_reply(&z, members), 3) ==
               "*3\r\n*2\r\n,13.36138933897018433\r\n,38.11555639549629859\r\n"
               "*2\r\n,15.08726745843887329\r\n,37.50266842333162032\r\n_\r\n");
    BOOST_TEST(resp(geo::geopos_reply(nullptr, std::vector<std::string>{"a"})) == "*1\r\n*-1\r\n");
    BOOST_TEST(resp(geo::geohash_reply(&z, members)) ==
               "*3\r\n$11\r\nsqc8b49rny0\r\n$11\r\nsqdtr74hyu0\r\n$-1\r\n");
    BOOST_TEST(resp(geo::geohash_reply(&z, members), 3) ==
               "*3\r\n$11\r\nsqc8b49rny0\r\n$11\r\nsqdtr74hyu0\r\n_\r\n");

    const std::vector<std::string> dist{"GEODIST", "Sicily", "Palermo", "Catania"};
    BOOST_TEST(resp(geo::geodist_reply(&z, dist, 1)) == "$11\r\n166274.1516\r\n");
    BOOST_TEST(resp(geo::geodist_reply(&z, dist, 1000)) == "$8\r\n166.2742\r\n");
    BOOST_TEST(resp(geo::geodist_reply(&z, dist, 1609.34)) == "$8\r\n103.3182\r\n");
    BOOST_TEST(resp(geo::geodist_reply(
                   &z, std::vector<std::string>{"GEODIST", "k", "Palermo", "Nope"}, 1)) ==
               "$-1\r\n");
    const auto unit = [](std::vector<std::string> argv) {
        auto u = geo::parse_geodist_unit(argv);
        return std::holds_alternative<redis_reply>(u) ? std::get<redis_reply>(u)._text
                                                      : std::to_string(std::get<double>(u));
    };
    BOOST_TEST(unit({"GEODIST", "k", "a", "b", "xx"}) ==
               "ERR unsupported unit provided. please use M, KM, FT, MI");
    BOOST_TEST(unit({"GEODIST", "k", "a", "b", "km", "x"}) == "ERR syntax error");
    BOOST_TEST(unit({"GEODIST", "k", "a", "b", "KM"}) == "1000.000000");
}

BOOST_AUTO_TEST_CASE(corners_decode_as_redis_prints_them) {
    const auto z = zset_of(geoadd(
        {"GEOADD", "pts", "-180", "85.05112878", "a", "180", "-85.05112878", "b", "0", "0", "c"}));
    BOOST_TEST(resp(geo::geopos_reply(&z, std::vector<std::string>{"a", "b", "c"})) ==
               "*3\r\n*2\r\n$22\r\n-179.99999731779098511\r\n$19\r\n85.0511287799999991\r\n"
               "*2\r\n$3\r\n180\r\n$21\r\n-85.05112751263942528\r\n"
               "*2\r\n$19\r\n0.00000268220901489\r\n$19\r\n0.00000126736058093\r\n");
    BOOST_TEST(resp(geo::geohash_reply(&z, std::vector<std::string>{"a", "b", "c"})) ==
               "*3\r\n$11\r\nbp05b5048p0\r\n$11\r\n00bh0hbj200\r\n$11\r\ns0000000000\r\n");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(searches)

BOOST_AUTO_TEST_CASE(radius_searches) {
    using f = geo::search_form;
    const auto z = sicily();
    BOOST_TEST(search(f::radius,
                      {"GEORADIUS", "Sicily", "15", "37", "200", "km", "WITHDIST", "WITHCOORD",
                       "WITHHASH"},
                      &z) ==
               "*3\r\n*4\r\n$9\r\nAgrigento\r\n$8\r\n130.4235\r\n:3479030013248308\r\n*2\r\n$19\r\n"
               "13.5833314061164856\r\n$20\r\n37.31666804993816555\r\n*4\r\n$7\r\nPalermo\r\n$8\r\n"
               "190.4424\r\n:3479099956230698\r\n*2\r\n$20\r\n13.36138933897018433\r\n$20\r\n"
               "38.11555639549629859\r\n*4\r\n$7\r\nCatania\r\n$7\r\n56.4413\r\n:3479447370796909"
               "\r\n*2\r\n$20\r\n15.08726745843887329\r\n$20\r\n37.50266842333162032\r\n");
    BOOST_TEST(search(f::radius, {"GEORADIUS", "Sicily", "15", "37", "200", "km", "ASC"}, &z) ==
               "*3\r\n$7\r\nCatania\r\n$9\r\nAgrigento\r\n$7\r\nPalermo\r\n");
    BOOST_TEST(search(f::radius,
                      {"GEORADIUS", "Sicily", "15", "37", "200", "km", "DESC", "COUNT", "1"},
                      &z) == "*1\r\n$7\r\nPalermo\r\n");
    BOOST_TEST(search(f::radius,
                      {"GEORADIUS", "Sicily", "15", "37", "200", "km", "COUNT", "1", "ANY"},
                      &z) == "*1\r\n$9\r\nAgrigento\r\n");
    BOOST_TEST(search(f::by_member,
                      {"GEORADIUSBYMEMBER", "Sicily", "Agrigento", "100", "km", "WITHDIST"}, &z) ==
               "*2\r\n*2\r\n$9\r\nAgrigento\r\n$6\r\n0.0000\r\n*2\r\n$7\r\nPalermo\r\n$7\r\n"
               "90.9778\r\n");
    // No source: an empty array, whatever the member.
    BOOST_TEST(search(f::by_member, {"GEORADIUSBYMEMBER", "nokey", "Nope", "100", "km"}, nullptr) ==
               "*0\r\n");
    // RESP3: coordinates are doubles, distances stay bulk strings.
    BOOST_TEST(search(f::radius,
                      {"GEORADIUS", "Sicily", "15", "37", "200", "km", "WITHDIST", "WITHCOORD",
                       "COUNT", "1"},
                      &z, 3) ==
               "*1\r\n*3\r\n$7\r\nCatania\r\n$7\r\n56.4413\r\n*2\r\n,15.08726745843887329\r\n,"
               "37.50266842333162032\r\n");
}

BOOST_AUTO_TEST_CASE(geosearch_by_box_and_radius) {
    using f = geo::search_form;
    const auto z = sicily();
    BOOST_TEST(
        search(f::search,
               {"GEOSEARCH", "Sicily", "FROMLONLAT", "15", "37", "BYBOX", "400", "400", "km", "ASC",
                "WITHCOORD", "WITHDIST"},
               &z) ==
        "*3\r\n*3\r\n$7\r\nCatania\r\n$7\r\n56.4413\r\n*2\r\n$20\r\n15.08726745843887329\r\n"
        "$20\r\n37.50266842333162032\r\n*3\r\n$9\r\nAgrigento\r\n$8\r\n130.4235\r\n*2\r\n$19"
        "\r\n13.5833314061164856\r\n$20\r\n37.31666804993816555\r\n*3\r\n$7\r\nPalermo\r\n$8"
        "\r\n190.4424\r\n*2\r\n$20\r\n13.36138933897018433\r\n$20\r\n38.11555639549629859\r\n");
    BOOST_TEST(search(f::search,
                      {"GEOSEARCH", "Sicily", "FROMMEMBER", "Palermo", "BYRADIUS", "100", "km"},
                      &z) == "*2\r\n$9\r\nAgrigento\r\n$7\r\nPalermo\r\n");
    BOOST_TEST(search(f::search, {"GEOSEARCH", "nokey", "FROMMEMBER", "x", "BYRADIUS", "1", "km"},
                      nullptr) == "*0\r\n");
}

BOOST_AUTO_TEST_CASE(search_errors_in_redis_order) {
    using f = geo::search_form;
    const auto z = sicily();
    const auto err = [&](f form, std::vector<std::string> argv) { return search(form, argv, &z); };
    BOOST_TEST(err(f::radius, {"GEORADIUS", "Sicily", "15", "37", "-1", "km"}) ==
               "-ERR radius cannot be negative\r\n");
    BOOST_TEST(err(f::radius, {"GEORADIUS", "Sicily", "15", "37", "x", "km"}) ==
               "-ERR need numeric radius\r\n");
    BOOST_TEST(err(f::radius, {"GEORADIUS", "Sicily", "15", "37", "1", "kmm"}) ==
               "-ERR unsupported unit provided. please use M, KM, FT, MI\r\n");
    BOOST_TEST(err(f::radius, {"GEORADIUS", "Sicily", "15", "37", "1", "km", "COUNT", "0"}) ==
               "-ERR COUNT must be > 0\r\n");
    BOOST_TEST(err(f::radius, {"GEORADIUS", "Sicily", "15", "37", "1", "km", "ANY"}) ==
               "-ERR the ANY argument requires COUNT argument\r\n");
    BOOST_TEST(err(f::radius,
                   {"GEORADIUS", "Sicily", "15", "37", "200", "km", "STORE", "dst", "WITHDIST"}) ==
               "-ERR STORE option in GEORADIUS is not compatible with WITHDIST, WITHHASH and "
               "WITHCOORD options\r\n");
    BOOST_TEST(err(f::radius_ro, {"GEORADIUS_RO", "Sicily", "15", "37", "200", "km", "STORE",
                                  "dst"}) == "-ERR syntax error\r\n");
    BOOST_TEST(err(f::by_member, {"GEORADIUSBYMEMBER", "Sicily", "Nope", "100", "km"}) ==
               "-ERR could not decode requested zset member\r\n");
    BOOST_TEST(err(f::search, {"GEOSEARCH", "Sicily", "FROMMEMBER", "Palermo", "FROMLONLAT", "1",
                               "1", "BYRADIUS", "100", "km"}) == "-ERR syntax error\r\n");
    BOOST_TEST(err(f::search, {"GEOSEARCH", "Sicily", "FROMLONLAT", "1", "1", "COUNT", "1"}) ==
               "-ERR exactly one of BYRADIUS and BYBOX can be specified for GEOSEARCH\r\n");
    BOOST_TEST(err(f::search, {"GEOSEARCH", "Sicily", "BYRADIUS", "1", "km", "COUNT", "1"}) ==
               "-ERR exactly one of FROMMEMBER or FROMLONLAT can be specified for GEOSEARCH\r\n");
    BOOST_TEST(err(f::search, {"GEOSEARCH", "Sicily", "FROMLONLAT", "1", "1", "BYRADIUS", "1", "km",
                               "STOREDIST"}) == "-ERR syntax error\r\n");
    BOOST_TEST(err(f::search, {"GEOSEARCH", "Sicily", "FROMMEMBER", "x", "BYRADIUS", "1", "km"}) ==
               "-ERR could not decode requested zset member\r\n");
    BOOST_TEST(err(f::search_store, {"GEOSEARCHSTORE", "d2", "Sicily", "FROMLONLAT", "15", "37",
                                     "BYBOX", "400", "400", "km", "WITHDIST"}) ==
               "-ERR GEOSEARCHSTORE is not compatible with WITHDIST, WITHHASH and WITHCOORD "
               "options\r\n");
}

BOOST_AUTO_TEST_CASE(stores_take_scores_or_distances) {
    using f = geo::search_form;
    const auto z = sicily();
    auto q = geo::parse_query(f::radius,
                              std::vector<std::string>{"GEORADIUS", "Sicily", "15", "37", "200",
                                                       "km", "STOREDIST", "dst"},
                              &z);
    BOOST_REQUIRE(std::holds_alternative<geo::query>(q));
    const auto& query = std::get<geo::query>(q);
    BOOST_TEST(query._store.value_or("") == "dst");
    auto entries = geo::store_entries(query, geo::run_query(z, query));
    std::ranges::sort(entries, {}, &redis_zset_entry::_score);
    BOOST_REQUIRE_EQUAL(entries.size(), 3U);
    // ZRANGE dst 0 -1 WITHSCORES after STOREDIST, as Redis printed them.
    BOOST_TEST(entries[0]._member == "Catania");
    BOOST_TEST(entries[0]._score == 56.4412578701582);
    BOOST_TEST(entries[1]._score == 130.42348706714702);
    BOOST_TEST(entries[2]._score == 190.44242984775784);
    // The store key, as COMMAND GETKEYS and cluster mode find it.
    BOOST_TEST(geo::radius_store_key(std::vector<std::string>{"GEORADIUS", "k", "1", "2", "3", "km",
                                                              "store", "a", "STOREDIST", "b"})
                   .value_or(0) == 9U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(apply)

using sm_type = redis_kv_state_machine<std::uint64_t>;

auto record(redis_command_id id, std::vector<std::string> args) -> std::vector<std::byte> {
    redis_kv_exec_command c;
    c._key = args.empty() ? "" : args[0];
    c._command_id = static_cast<std::uint16_t>(id);
    c._now_ms = 1000;
    c._mutable_keys = {std::byte{0}};
    c._args = std::move(args);
    return encode_redis_kv_command(c);
}

auto exec(sm_type& sm, std::uint64_t& index, redis_command_id id, std::vector<std::string> args)
    -> redis_reply {
    return decode_redis_reply(sm.apply(record(id, std::move(args)), ++index));
}

// Builds without Lua stop at format level 4, so they hold no sorted sets.
BOOST_AUTO_TEST_CASE(a_store_record_replaces_the_destination,
                     *boost::unit_test::enable_if<k_redis_has_scripting>()) {
    sm_type sm;
    std::uint64_t index = 0;
    const auto store = [&](std::vector<std::string> args) {
        return exec(sm, index, redis_command_id::geosearchstore, std::move(args));
    };
    const std::vector<std::string> one{"d",    "1000000",
                                       "1000", redis_zset_detail::score_arg(2.5),
                                       "b",    redis_zset_detail::score_arg(1.5),
                                       "a"};
    // Below level 8 a geo store is refused like every sorted-set record.
    (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 7}), ++index);
    BOOST_CHECK(sm.apply(record(redis_command_id::geosearchstore, one), ++index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", k_redis_zset_level}),
                   ++index);
    BOOST_TEST(store(one)._integer == 2);
    BOOST_TEST(resp(sm.evaluate_read(redis_command_id::zrange, "d",
                                     std::vector<std::string>{"0", "-1"}, 1000)) ==
               "*2\r\n$1\r\na\r\n$1\r\nb\r\n");
    // GEORADIUS's record has the same form; storing nothing deletes.
    BOOST_TEST(exec(sm, index, redis_command_id::georadius, {"d", "1000000", "1000"})._integer ==
               0);
    BOOST_TEST(resp(sm.evaluate_read(redis_command_id::zcard, "d", std::vector<std::string>{},
                                     1000)) == ":0\r\n");
    BOOST_TEST(store({"d", "1000000", "1000", "nothex", "a"}).is_error());
    // The limits apply to what is stored.
    BOOST_TEST(store({"d", "1000000", "1", redis_zset_detail::score_arg(1), "a",
                      redis_zset_detail::score_arg(2), "b"})
                   .is_error());
}

BOOST_AUTO_TEST_SUITE_END()
