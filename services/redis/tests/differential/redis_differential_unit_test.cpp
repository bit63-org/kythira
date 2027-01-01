// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE redis_differential_unit_test
#include <boost/test/unit_test.hpp>

#include "redis_differential.hpp"

#include <kythira/redis/redis_command_ids.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

// The differential harness without containers: the reply parser, the
// generator's determinism, the comparison rules, the recording format, and
// the committed recordings in recs/ (redis_differential.hpp,
// redis_differential_test.cpp for the container run).

namespace diff = kythira::redis_diff;
namespace fs = std::filesystem;

namespace {

auto bulk(std::string s) -> diff::reply {
    return diff::reply{diff::reply_kind::bulk, std::move(s), 0, {}};
}
auto integer(std::int64_t v) -> diff::reply {
    return diff::reply{diff::reply_kind::integer, {}, v, {}};
}
auto cmd(std::vector<std::string> argv) -> diff::command {
    return diff::command{std::move(argv), "test"};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(parser)

BOOST_AUTO_TEST_CASE(parses_every_resp2_and_resp3_type) {
    using diff::reply_kind;
    BOOST_TEST((diff::parse_one("+OK\r\n").kind == reply_kind::simple));
    BOOST_TEST(diff::parse_one("-ERR x y\r\n").text == "ERR x y");
    BOOST_TEST(diff::parse_one(":-42\r\n").integer == -42);
    BOOST_TEST(diff::parse_one("$5\r\nhe\r\no\r\n").text == "he\r\no");
    BOOST_TEST((diff::parse_one("$-1\r\n").kind == reply_kind::null));
    BOOST_TEST((diff::parse_one("*-1\r\n").kind == reply_kind::null));
    BOOST_TEST((diff::parse_one("_\r\n").kind == reply_kind::null));
    BOOST_TEST(diff::parse_one(",3.5\r\n").text == "3.5");
    BOOST_TEST(diff::parse_one("#t\r\n").integer == 1);
    BOOST_TEST(diff::parse_one("(123456789012345678901234\r\n").text == "123456789012345678901234");
    BOOST_TEST(diff::parse_one("!7\r\nERR bad\r\n").text == "ERR bad");
    BOOST_TEST(diff::parse_one("=8\r\ntxt:abcd\r\n").text == "abcd");
    auto arr = diff::parse_one("*3\r\n:1\r\n$1\r\na\r\n*0\r\n");
    BOOST_TEST(arr.items.size() == 3U);
    BOOST_TEST((arr.items[2].kind == reply_kind::array));
    auto map = diff::parse_one("%1\r\n+k\r\n:2\r\n");
    BOOST_TEST(map.items.size() == 2U);
    BOOST_TEST((diff::parse_one("~2\r\n:1\r\n:2\r\n").kind == reply_kind::set));
    BOOST_TEST((diff::parse_one(">1\r\n+x\r\n").kind == reply_kind::push));
    // An attribute map is dropped and the reply it annotates is returned.
    BOOST_TEST(diff::parse_one("|1\r\n+ttl\r\n:3\r\n:7\r\n").integer == 7);
}

BOOST_AUTO_TEST_CASE(partial_input_asks_for_more_and_leaves_pos) {
    const std::string whole = "*2\r\n$3\r\nfoo\r\n:9\r\n+next\r\n";
    for (std::size_t cut = 0; cut < 17; ++cut) {
        std::size_t pos = 0;
        BOOST_TEST(!diff::parse_reply(std::string_view(whole).substr(0, cut), pos).has_value());
        BOOST_TEST(pos == 0U);
    }
    std::size_t pos = 0;
    auto r = diff::parse_reply(whole, pos);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(pos == 17U);
    BOOST_TEST(diff::parse_reply(whole, pos)->text == "next");
}

BOOST_AUTO_TEST_CASE(malformed_input_throws) {
    BOOST_CHECK_THROW(diff::parse_one("?x\r\n"), std::runtime_error);
    BOOST_CHECK_THROW(diff::parse_one(":12a\r\n"), std::runtime_error);
    BOOST_CHECK_THROW(diff::parse_one("$2\r\nabcd\r\n"), std::runtime_error);
    BOOST_CHECK_THROW(diff::parse_one("+OK\r\n+OK\r\n"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(display_is_one_line) {
    BOOST_TEST(diff::display(diff::parse_one("$3\r\na\"\n\r\n")) == R"("a\"\x0a")");
    BOOST_TEST(diff::display(diff::parse_one("%1\r\n+k\r\n:2\r\n")) == "{+k: (integer) 2}");
    BOOST_TEST(diff::display(diff::parse_one("*2\r\n$-1\r\n-ERR e\r\n")) ==
               "[(nil), (error) ERR e]");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(generator)

BOOST_AUTO_TEST_CASE(same_seed_same_stream_different_seed_different_stream) {
    diff::generator_options opt;
    BOOST_TEST((diff::generate(7, opt) == diff::generate(7, opt)));
    BOOST_TEST(diff::fingerprint(diff::generate(7, opt)) !=
               diff::fingerprint(diff::generate(8, opt)));
}

// The golden fingerprint: if this changes, a seed now produces a different
// stream, so recs/ no longer matches. Bump k_generator_version, regenerate
// recs/ (README.md) and update the value here in the same change.
BOOST_AUTO_TEST_CASE(seed_one_is_stable) {
    diff::generator_options opt;
    opt.tag = "s1";
    const auto stream = diff::generate(1, opt);
    BOOST_TEST(diff::k_generator_version == 8);
    BOOST_TEST(diff::fingerprint(stream) == 0xbf871d86cedc4eeeULL,
               std::hex << diff::fingerprint(stream));
    // Version 7's stream (the bitmap and HyperLogLog shapes' version) is
    // reproduced too.
    auto v7opt = opt;
    v7opt.version = 7;
    BOOST_TEST(diff::fingerprint(diff::generate(1, v7opt)) == 0x690433f6ca195c8fULL);
    // Version 6's stream (the consumer-group shapes' version) is reproduced
    // too.
    auto v6opt = opt;
    v6opt.version = 6;
    BOOST_TEST(diff::fingerprint(diff::generate(1, v6opt)) == 0x351c970b55bc21daULL);
    // Version 5's stream (the stream shapes' version) is reproduced too.
    auto v5opt = opt;
    v5opt.version = 5;
    BOOST_TEST(diff::fingerprint(diff::generate(1, v5opt)) == 0x4213899c95e85001ULL);
    // Version 4's stream too (the geo shapes' recordings were made with it).
    auto v4opt = opt;
    v4opt.version = 4;
    BOOST_TEST(diff::fingerprint(diff::generate(1, v4opt)) == 0x3ca28167a36c1a8dULL);
    // Version 2's stream is still reproduced exactly, so the AWS recordings
    // made with it stay checkable.
    opt.version = 2;
    const auto v2 = diff::generate(1, opt);
    BOOST_TEST(diff::fingerprint(v2) == 0x57d751085589e14cULL, std::hex << diff::fingerprint(v2));
    BOOST_TEST(diff::stream_keys(opt).size() == 32U);
}

BOOST_AUTO_TEST_CASE(keys_stay_in_the_key_space_and_blocks_are_whole) {
    diff::generator_options opt;
    opt.length = 3000;
    opt.tag = "x";
    const auto stream = diff::generate(42, opt);
    BOOST_TEST(stream.size() >= opt.length);
    const auto all_keys = diff::stream_keys(opt);
    const std::set<std::string> keys(all_keys.begin(), all_keys.end());
    BOOST_TEST(keys.size() == 80U);
    std::set<std::string> shapes;
    int depth = 0;
    for (const auto& c : stream) {
        shapes.insert(c.shape);
        const auto name = diff::detail::upper(c.argv.front());
        if (name == "MULTI" && c.shape == "multi_exec") {
            BOOST_TEST(depth == 0);
            depth = 1;
        } else if ((name == "EXEC" || name == "DISCARD") && c.shape == "multi_exec") {
            depth = 0;
        }
        for (std::size_t i = 1; i < c.argv.size(); ++i) {
            const auto& a = c.argv[i];
            if (a.ends_with(":x") && !a.starts_with("*") && a != "g0" && a != "c0") {
                BOOST_TEST(keys.contains(a), a);
            }
        }
    }
    BOOST_TEST(depth == 0);
    // Every shape turns up in a long stream.
    BOOST_TEST(shapes.size() == diff::shapes().size());
}

// Every shipped command is generated, or excluded with a reason
// (redis_differential.hpp's excluded_commands()).
BOOST_AUTO_TEST_CASE(every_shipped_command_is_generated_or_excluded) {
    diff::generator_options opt;
    opt.length = 20000;
    opt.tag = "x";
    std::set<std::string> generated;
    for (const auto& c : diff::generate(7, opt)) {
        generated.insert(diff::detail::upper(c.argv.front()));
    }
    for (const auto& info : kythira::k_redis_commands) {
        if (info.status != kythira::redis_command_status::shipped) {
            continue;
        }
        const std::string name(info.name);
        const bool excluded = diff::excluded_commands().contains(name);
        BOOST_TEST((generated.contains(name) || excluded),
                   name << " is shipped but neither generated nor excluded");
        BOOST_TEST((!generated.contains(name) || !excluded), name << " is both");
    }
    for (const auto& [name, why] : diff::excluded_commands()) {
        BOOST_TEST(kythira::find_redis_command(name) != nullptr, name << " is not in the registry");
        BOOST_TEST(!why.empty());
    }
}

BOOST_AUTO_TEST_CASE(transactions_off_leaves_out_transaction_shapes) {
    diff::generator_options opt;
    opt.length = 2000;
    opt.transactions = false;
    for (const auto& c : diff::generate(3, opt)) {
        const auto name = diff::detail::upper(c.argv.front());
        BOOST_TEST(name != "MULTI");
        BOOST_TEST(name != "MSET");
        BOOST_TEST(name != "MGET");
        BOOST_TEST(name != "WATCH");
        BOOST_TEST((name != "DEL" || c.argv.size() <= 2));
    }
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(comparison)

BOOST_AUTO_TEST_CASE(either_reference_is_a_match) {
    const auto c = cmd({"GET", "a:t"});
    BOOST_TEST((diff::classify(c, bulk("x"), bulk("y"), bulk("y")).result == diff::outcome::same));
    BOOST_TEST(
        (diff::classify(c, bulk("x"), std::nullopt, bulk("x")).result == diff::outcome::same));
    BOOST_TEST(
        (diff::classify(c, bulk("x"), bulk("y"), bulk("z")).result == diff::outcome::differs));
}

BOOST_AUTO_TEST_CASE(ttl_clock_tolerance) {
    const auto c = cmd({"TTL", "a:t"});
    auto v = diff::classify(c, integer(100), integer(100), integer(102));
    BOOST_TEST((v.result == diff::outcome::allowed));
    BOOST_TEST(v.rule == "clock");
    BOOST_TEST((diff::classify(c, integer(100), integer(100), integer(103)).result ==
                diff::outcome::differs));
    // -1 and -2 are exact answers, not clock readings.
    BOOST_TEST((diff::classify(c, integer(-2), integer(-2), integer(-1)).result ==
                diff::outcome::differs));
    BOOST_TEST((diff::classify(cmd({"STRLEN", "a:t"}), integer(1), integer(1), integer(2)).result ==
                diff::outcome::differs));
}

BOOST_AUTO_TEST_CASE(d2_unordered_collections) {
    const auto a = diff::parse_one("*2\r\n$1\r\nx\r\n$1\r\ny\r\n");
    const auto b = diff::parse_one("*2\r\n$1\r\ny\r\n$1\r\nx\r\n");
    auto v = diff::classify(cmd({"SMEMBERS", "s"}), a, a, b);
    BOOST_TEST(v.rule == "D2");
    BOOST_TEST((diff::classify(cmd({"MGET", "x", "y"}), a, a, b).result == diff::outcome::differs));
    const auto m1 = diff::parse_one("%2\r\n+f\r\n:1\r\n+g\r\n:2\r\n");
    const auto m2 = diff::parse_one("%2\r\n+g\r\n:2\r\n+f\r\n:1\r\n");
    const auto m3 = diff::parse_one("%2\r\n+g\r\n:1\r\n+f\r\n:2\r\n");
    BOOST_TEST(diff::classify(cmd({"HGETALL", "h"}), m1, m1, m2).rule == "D2");
    BOOST_TEST(
        (diff::classify(cmd({"HGETALL", "h"}), m1, m1, m3).result == diff::outcome::differs));
}

BOOST_AUTO_TEST_CASE(d13_xinfo_radix_counts) {
    const auto info = [](int keys, int nodes, int length) {
        return "*6\r\n$6\r\nlength\r\n:" + std::to_string(length) +
               "\r\n$15\r\nradix-tree-keys\r\n:" + std::to_string(keys) +
               "\r\n$16\r\nradix-tree-nodes\r\n:" + std::to_string(nodes) + "\r\n";
    };
    const auto redis = diff::parse_one(info(2, 3, 150));
    const auto c = cmd({"XINFO", "STREAM", "x"});
    BOOST_TEST(diff::classify(c, redis, redis, diff::parse_one(info(1, 2, 150))).rule == "D13");
    BOOST_TEST((diff::classify(c, redis, redis, diff::parse_one(info(1, 2, 149))).result ==
                diff::outcome::differs));
    BOOST_TEST((diff::classify(cmd({"XRANGE", "x", "-", "+"}), redis, redis,
                               diff::parse_one(info(1, 2, 150)))
                    .result == diff::outcome::differs));
    const auto map = [](int keys) {
        return "%2\r\n+length\r\n:5\r\n+radix-tree-keys\r\n:" + std::to_string(keys) + "\r\n";
    };
    const auto r3 = diff::parse_one(map(2));
    BOOST_TEST(diff::classify(c, r3, r3, diff::parse_one(map(1))).rule == "D13");
}

// Consumer-group idle times count from when each server ran, so only
// they may differ: an entry's idle in XPENDING's extended form and a
// consumer's idle and inactive in XINFO CONSUMERS, in RESP2 and RESP3.
BOOST_AUTO_TEST_CASE(idle_times_of_consumer_groups) {
    const auto pending = [](int idle, int deliveries) {
        return "*1\r\n*4\r\n$3\r\n1-1\r\n$2\r\nc0\r\n:" + std::to_string(idle) +
               "\r\n:" + std::to_string(deliveries) + "\r\n";
    };
    const auto xp = cmd({"XPENDING", "k", "g0", "-", "+", "5"});
    const auto redis = diff::parse_one(pending(12, 1));
    BOOST_TEST(diff::classify(xp, redis, redis, diff::parse_one(pending(40, 1))).rule == "idle");
    BOOST_TEST((diff::classify(xp, redis, redis, diff::parse_one(pending(12, 2))).result ==
                diff::outcome::differs));
    // The summary form has no times.
    BOOST_TEST(
        (diff::classify(cmd({"XPENDING", "k", "g0"}), redis, redis, diff::parse_one(pending(40, 1)))
             .result == diff::outcome::differs));
    const auto consumers = [](int pending, int idle, int inactive) {
        return "*1\r\n*8\r\n$4\r\nname\r\n$2\r\nc0\r\n$7\r\npending\r\n:" +
               std::to_string(pending) + "\r\n$4\r\nidle\r\n:" + std::to_string(idle) +
               "\r\n$8\r\ninactive\r\n:" + std::to_string(inactive) + "\r\n";
    };
    const auto xc = cmd({"XINFO", "CONSUMERS", "k", "g0"});
    const auto r2 = diff::parse_one(consumers(1, 5, -1));
    BOOST_TEST(diff::classify(xc, r2, r2, diff::parse_one(consumers(1, 9, 3))).rule == "idle");
    BOOST_TEST((diff::classify(xc, r2, r2, diff::parse_one(consumers(2, 5, -1))).result ==
                diff::outcome::differs));
    const auto map = [](int idle) {
        return "*1\r\n%2\r\n+name\r\n$2\r\nc0\r\n+idle\r\n:" + std::to_string(idle) + "\r\n";
    };
    const auto r3 = diff::parse_one(map(5));
    BOOST_TEST(diff::classify(xc, r3, r3, diff::parse_one(map(8))).rule == "idle");
}

// Every gap names the task that closes it, and the list is explicit here so
// adding a gap is a visible decision in review, not a silent widening.
BOOST_AUTO_TEST_CASE(rules_are_named_and_gaps_name_their_task) {
    std::set<std::string> ids;
    for (const auto& r : diff::rules()) {
        BOOST_TEST(ids.insert(r.id).second, "duplicate rule " << r.id);
        BOOST_TEST(!r.description.empty());
        if (r.id.front() == 'G') {
            BOOST_TEST(r.reference.find("task") != std::string::npos, r.id);
        }
    }
    const std::set<std::string> expected{"clock", "bitcount", "D1", "D2", "D13", "idle"};
    BOOST_TEST((ids == expected));
}

// The AWS-only rules cover what the serverless recordings showed and nothing
// broader: a KEYS that AWS refused may be served, but an error the gateway
// gives where AWS answered is still a difference, and the unknown-command
// wording is allowed only when both sides refuse the same command.
BOOST_AUTO_TEST_CASE(aws_rules_cover_only_what_aws_does_differently) {
    std::set<std::string> ids;
    for (const auto& r : diff::aws_rules()) {
        BOOST_TEST(ids.insert(r.id).second, "duplicate rule " << r.id);
        BOOST_TEST(r.id.front() == 'A');
        BOOST_TEST(!r.description.empty());
    }
    const std::set<std::string> expected{"A1", "A2"};
    BOOST_TEST((ids == expected));

    auto err = [](std::string t) {
        diff::reply r;
        r.kind = diff::reply_kind::error;
        r.text = std::move(t);
        return r;
    };
    diff::reply list;
    list.kind = diff::reply_kind::array;
    const auto aws_keys = err("ERR unknown command 'keys', with args beginning with: *:{s1}");
    BOOST_TEST(
        diff::classify(cmd({"KEYS", "*:{s1}"}), aws_keys, std::nullopt, list, diff::aws_rules())
            .rule == "A1");
    BOOST_TEST((diff::classify(cmd({"KEYS", "*:{s1}"}), aws_keys, std::nullopt, list).result ==
                diff::outcome::differs));
    BOOST_TEST((diff::classify(cmd({"KEYS", "*:{s1}"}), list, std::nullopt,
                               err("ERR unknown command 'KEYS'"), diff::aws_rules())
                    .result == diff::outcome::differs));

    const auto aws_nope = err("ERR unknown command 'kydiffnope', with args beginning with: a:{s2}");
    const auto gw_nope =
        err("ERR unknown command 'KYDIFFNOPE', with args beginning with: 'a:{s2}' ");
    BOOST_TEST(diff::classify(cmd({"KYDIFFNOPE", "a:{s2}"}), aws_nope, std::nullopt, gw_nope,
                              diff::aws_rules())
                   .rule == "A2");
    BOOST_TEST((diff::classify(cmd({"GET", "a"}), err("ERR unknown command 'get'"), std::nullopt,
                               err("WRONGTYPE Operation"), diff::aws_rules())
                    .result == diff::outcome::differs));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(recordings)

BOOST_AUTO_TEST_CASE(round_trip) {
    diff::recording r;
    r.server = "redis";
    r.version = "7.2.17";
    r.date = "2026-11-18";
    r.seed = 9;
    r.length = 1;
    r.entries.push_back({{"SET", "a:s9", "q\"\\"}, "set", "+OK\r\n", "+OK\r\n"});
    const auto text = diff::serialize(r);
    const auto back = diff::recording_from_json(boost::json::parse(text));
    BOOST_TEST(back.server == r.server);
    BOOST_TEST(back.seed == r.seed);
    BOOST_REQUIRE(back.entries.size() == 1U);
    BOOST_TEST((back.entries[0].argv == r.entries[0].argv));
    BOOST_TEST(back.entries[0].resp3 == "+OK\r\n");
}

// recs/ holds what Redis 7.2 and Valkey 8 answered to the default streams.
// Each must still be the stream its seed generates (else it is stale), and
// every reply must parse. Where the two references disagree is reported, so
// a regeneration that changes the set shows up in the log.
BOOST_AUTO_TEST_CASE(committed_recordings_match_the_generator) {
    const fs::path dir = KYTHIRA_REDIS_DIFF_RECS_DIR;
    std::size_t files = 0;
    std::map<std::uint64_t, std::map<std::string, diff::recording>> by_seed;
    for (const auto& f : fs::directory_iterator(dir)) {
        if (f.path().extension() != ".json") {
            continue;
        }
        ++files;
        std::ifstream in(f.path());
        std::stringstream text;
        text << in.rdbuf();
        auto rec = diff::recording_from_json(boost::json::parse(text.str()));
        BOOST_TEST(rec.generator_version == diff::k_generator_version, f.path());
        diff::generator_options opt;
        opt.length = rec.length;
        opt.tag = rec.key_tag();
        opt.version = rec.generator_version;
        const auto stream = diff::generate(rec.seed, opt);
        BOOST_REQUIRE_EQUAL(stream.size(), rec.entries.size());
        for (std::size_t i = 0; i < stream.size(); ++i) {
            BOOST_TEST((stream[i].argv == rec.entries[i].argv), f.path() << " entry " << i);
            BOOST_CHECK_NO_THROW(diff::parse_one(rec.entries[i].resp2));
            BOOST_CHECK_NO_THROW(diff::parse_one(rec.entries[i].resp3));
        }
        by_seed[rec.seed][rec.server] = std::move(rec);
    }
    BOOST_TEST(files >= 2U);
    for (const auto& [seed, servers] : by_seed) {
        if (!servers.contains("redis") || !servers.contains("valkey")) {
            continue;
        }
        const auto& r = servers.at("redis");
        const auto& v = servers.at("valkey");
        std::size_t differ = 0;
        for (std::size_t i = 0; i < r.entries.size(); ++i) {
            differ += r.entries[i].resp2 != v.entries[i].resp2 ? 1 : 0;
            differ += r.entries[i].resp3 != v.entries[i].resp3 ? 1 : 0;
        }
        BOOST_TEST_MESSAGE("seed " << seed << ": Redis " << r.version << " and Valkey " << v.version
                                   << " disagree on " << differ << " replies");
    }
}

// recs/aws/ holds what ElastiCache (Valkey and Redis OSS) and MemoryDB
// answered (Requirement 25.1), recorded by the dispatch-only real-cloud
// bundle with redis_differential_record. Each must still be its seed's
// stream under its hash tag, and name the engine, version and date. The
// directory is empty until the first recording run.
BOOST_AUTO_TEST_CASE(committed_aws_recordings_match_the_generator) {
    const fs::path dir = fs::path(KYTHIRA_REDIS_DIFF_RECS_DIR) / "aws";
    if (!fs::exists(dir)) {
        BOOST_TEST_MESSAGE("no AWS recordings yet");
        return;
    }
    for (const auto& f : fs::directory_iterator(dir)) {
        if (f.path().extension() != ".json") {
            continue;
        }
        std::ifstream in(f.path());
        std::stringstream text;
        text << in.rdbuf();
        const auto rec = diff::recording_from_json(boost::json::parse(text.str()));
        BOOST_TEST((rec.server == "elasticache-valkey" || rec.server == "elasticache-redis" ||
                    rec.server == "memorydb"),
                   f.path());
        BOOST_TEST(!rec.version.empty(), f.path());
        BOOST_TEST(rec.date.size() == 10U, f.path());
        BOOST_TEST(rec.tag == "{s" + std::to_string(rec.seed) + "}", f.path());
        diff::generator_options opt;
        opt.length = rec.length;
        opt.tag = rec.key_tag();
        opt.version = rec.generator_version;
        const auto stream = diff::generate(rec.seed, opt);
        BOOST_REQUIRE_EQUAL(stream.size(), rec.entries.size());
        for (std::size_t i = 0; i < stream.size(); ++i) {
            BOOST_TEST((stream[i].argv == rec.entries[i].argv), f.path() << " entry " << i);
            BOOST_CHECK_NO_THROW(diff::parse_one(rec.entries[i].resp2));
            if (!rec.entries[i].resp3.empty()) {
                BOOST_CHECK_NO_THROW(diff::parse_one(rec.entries[i].resp3));
            }
        }
    }
}

// A recording's tag survives a round trip, and one without a tag keeps its
// original bytes (the committed Redis and Valkey recordings have none).
BOOST_AUTO_TEST_CASE(recording_tag_round_trips) {
    diff::recording r;
    r.server = "memorydb";
    r.version = "7.1";
    r.date = "2026-11-19";
    r.seed = 2;
    r.length = 1;
    r.entries.push_back({{"GET", "a:{s2}"}, "get", "$-1\r\n", "_\r\n"});
    BOOST_TEST(r.key_tag() == "s2");
    BOOST_TEST(diff::serialize(r).find("\"tag\"") == std::string::npos);
    r.tag = "{s2}";
    const auto back = diff::recording_from_json(boost::json::parse(diff::serialize(r)));
    BOOST_TEST(back.tag == "{s2}");
    BOOST_TEST(back.key_tag() == "{s2}");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_CASE(difference_table_escapes_pipes) {
    diff::difference_row row{1,           3,           4,         {"ECHO", "a|b"},
                             bulk("a|b"), bulk("a|b"), bulk("c"), "DIFFERS"};
    const auto t = diff::render_difference_table({row});
    BOOST_TEST(t.find("`ECHO a\\|b`") != std::string::npos);
    BOOST_TEST(t.find("| DIFFERS |") != std::string::npos);
}
