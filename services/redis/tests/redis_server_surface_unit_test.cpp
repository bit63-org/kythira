// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_server_surface_unit_test.cpp
/// @brief The server surface's pure parts (.kiro/specs/
///        redis-general-data-types/ task 45, Requirement 45.6):
///        `LOLWUT`'s pictures and the latency graph's sparkline against
///        fingerprints of Redis's own C code (golden/redis/
///        lolwut_vectors.txt), `LOLWUT`'s versions and errors, the
///        latency monitor's one-slot-per-second series, its doctor and
///        histogram, and INFO's field filling.

#define BOOST_TEST_MODULE redis_server_surface_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_client_info.hpp>
#include <kythira/redis/redis_debug.hpp>
#include <kythira/redis/redis_info_fields.hpp>
#include <kythira/redis/redis_latency.hpp>
#include <kythira/redis/redis_lolwut.hpp>
#include <kythira/redis/redis_monitor.hpp>
#include <kythira/redis/redis_command_ids.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#ifndef KYTHIRA_REDIS_GOLDEN_DIR
#error "KYTHIRA_REDIS_GOLDEN_DIR must name services/redis/tests/golden/redis"
#endif

namespace {

using namespace kythira;

auto fnv(std::string_view s) -> std::uint64_t {
    std::uint64_t h = 14695981039346656037ULL;
    for (const char c : s) {
        h ^= static_cast<unsigned char>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

/// libc's rand() itself, so the pictures draw what Redis's code draws.
struct libc_dice {
    auto roll() -> int { return std::rand(); }  // NOLINT(cert-msc30-c,cert-msc50-cpp)
    static constexpr int k_max = RAND_MAX;
};

}  // namespace

BOOST_AUTO_TEST_CASE(pictures_and_sparklines_match_redis) {
#if !defined(__GLIBC__)
    BOOST_TEST_MESSAGE("the fingerprints were drawn with glibc's rand()");
    return;
#else
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/lolwut_vectors.txt");
    BOOST_REQUIRE(in);
    std::string line;
    int cases = 0;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') {
            continue;
        }
        std::istringstream f(line);
        std::vector<std::string> t;
        for (std::string w; f >> w;) {
            t.push_back(w);
        }
        BOOST_REQUIRE_GE(t.size(), 5U);
        std::srand(static_cast<unsigned>(std::stoul(t[1])));  // NOLINT(cert-msc32-c,cert-msc51-cpp)
        libc_dice d;
        std::string drawn;
        if (t[0] == "5") {
            drawn = redis_lolwut::render_braille(
                redis_lolwut::schotter(std::stoi(t[2]), std::stoi(t[3]), std::stoi(t[4]), d));
        } else if (t[0] == "6") {
            redis_lolwut::canvas c(std::stoi(t[2]), std::stoi(t[3]), 3);
            redis_lolwut::draw_skyline(c, d);
            drawn = redis_lolwut::render_colors(c);
        } else {
            const int n = std::stoi(t[2]);
            const int mod = std::stoi(t[3]);
            std::vector<redis_latency::spark_sample> seq;
            for (int i = 0; i < n; ++i) {
                const int x = std::rand() % mod;  // NOLINT(cert-msc30-c,cert-msc50-cpp)
                const auto label =
                    std::to_string(std::rand() % 200) + "s";  // NOLINT(cert-msc30-c,cert-msc50-cpp)
                const bool labelled =
                    (std::rand() % 3) != 0;  // NOLINT(cert-msc30-c,cert-msc50-cpp)
                seq.push_back({static_cast<double>(x), labelled ? label : std::string()});
            }
            drawn = redis_latency::sparkline(seq, std::stoul(t[4]), 4, true);
        }
        std::array<char, 17> fp{};
        std::snprintf(fp.data(), fp.size(), "%016llx", static_cast<unsigned long long>(fnv(drawn)));
        BOOST_TEST(std::string(fp.data()) == t.back(), line);
        ++cases;
    }
    BOOST_TEST(cases == 200);
#endif
}

BOOST_AUTO_TEST_CASE(lolwut_versions_and_errors) {
    redis_lolwut::dice d(7);
    const auto run = [&](std::vector<std::string> args) {
        return redis_lolwut::lolwut(args, "7.0.0", d);
    };
    const auto run_text = [&](std::vector<std::string> args) {
        return run(std::move(args))._text.value_or("(error)");
    };
    // Any version but 5 and 6 (and 4.9, 5.9) prints the version line only.
    BOOST_TEST(run_text({}) == "Redis ver. 7.0.0\n");
    BOOST_TEST(run_text({"5", "x"}) == "Redis ver. 7.0.0\n");
    BOOST_TEST(run_text({"VERSION", "7"}) == "Redis ver. 7.0.0\n");
    const auto five = run_text({"version", "5", "10", "2", "2"});
    BOOST_TEST(
        five.ends_with("\nGeorg Nees - schotter, plotter on paper, 1968. Redis ver. 7.0.0\n"));
    const auto six = run_text({"VERSION", "6", "3", "2"});
    BOOST_TEST(
        six.ends_with("Original 8 bit image from Plaguemon by hikikomori. Redis ver. 7.0.0\n"));
    BOOST_TEST(run({"VERSION", "x"})._error == "ERR value is not an integer or out of range");
    BOOST_TEST(run({"VERSION", "5", "x"})._error == "ERR value is not an integer or out of range");
    BOOST_TEST(run({"VERSION", "6", "1", "x"})._error ==
               "ERR value is not an integer or out of range");
    // Sizes are clamped, as Redis clamps them.
    BOOST_TEST(run({"VERSION", "5", "-3", "0", "0"})._text.has_value());
    BOOST_TEST(run({"VERSION", "6", "0", "0"})._text.has_value());
}

BOOST_AUTO_TEST_CASE(latency_series_keeps_one_slot_per_second) {
    redis_latency::series ts;
    ts.add(100, 5);
    ts.add(100, 3);  // same second, lower: ignored
    ts.add(100, 9);  // same second, higher: replaces
    ts.add(101, 2);
    const auto samples = ts.in_order();
    BOOST_REQUIRE_EQUAL(samples.size(), 2U);
    BOOST_TEST(samples[0]._time == 100);
    BOOST_TEST(samples[0]._latency == 9U);
    BOOST_TEST(samples[1]._latency == 2U);
    BOOST_TEST(ts._max == 9U);
    BOOST_TEST(ts.latest()._time == 101);
    // 160 slots: the oldest go first.
    for (std::int64_t t = 200; t < 400; ++t) {
        ts.add(t, 1);
    }
    const auto later = ts.in_order();
    BOOST_TEST(later.size() == redis_latency::k_samples);
    BOOST_TEST(later.front()._time == 240);
    BOOST_TEST(later.back()._time == 399);

    redis_latency::monitor m;
    m.add("command", 10, 20);
    m.add("fast-command", 10, 1);
    BOOST_TEST(m.snapshot().size() == 2U);
    BOOST_TEST(m.reset({"COMMAND", "nosuch"}) == 1);
    BOOST_TEST(m.reset({}) == 1);
    BOOST_TEST(m.snapshot().empty());
}

BOOST_AUTO_TEST_CASE(latency_doctor_and_graph) {
    std::map<std::string, redis_latency::series, std::less<>> none;
    BOOST_TEST(
        redis_latency::doctor(none, 0, 10000, 128, 0)
            .starts_with("I'm sorry, Dave, I can't do that. Latency monitoring is disabled"));
    BOOST_TEST(redis_latency::doctor(none, 100, 10000, 128, 0)
                   .starts_with("Dave, no latency spike was observed"));
    std::map<std::string, redis_latency::series, std::less<>> events;
    events["command"].add(1000, 120);
    events["command"].add(1002, 80);
    const auto report = redis_latency::doctor(events, 100, 10000, 128, 1010);
    BOOST_TEST(report.starts_with("Dave, I have observed latency spikes in this Redis instance."));
    BOOST_TEST(report.find("1. command: 2 latency spikes (average 100ms, mean deviation 20ms, "
                           "period 5.00 sec). Worst all time event 120ms.") != std::string::npos);
    BOOST_TEST(report.find("- Check your Slow Log") != std::string::npos);
    const auto g = redis_latency::graph("command", events["command"], 1010);
    BOOST_TEST(g.starts_with("command - high 120 ms, low 80 ms (all time high 120 ms)\n" +
                             std::string(80, '-') + "\n"));
}

BOOST_AUTO_TEST_CASE(histogram_buckets_double) {
    redis_latency::histogram h;
    for (const std::uint64_t us : {0, 0, 1, 3, 3, 900}) {
        h.add(us);
    }
    const auto [calls, buckets] = h.cumulative();
    BOOST_TEST(calls == 6U);
    const std::vector<std::pair<std::uint64_t, std::uint64_t>> want = {
        {1, 2}, {2, 3}, {4, 5}, {1024, 6}};
    BOOST_TEST(buckets == want);
}

BOOST_AUTO_TEST_CASE(info_fills_missing_redis_fields) {
    const std::string text =
        "# Server\r\nredis_version:7.0.0\r\nos:Linux\r\n\r\n# CPU\r\n"
        "used_cpu_sys:1.000000\r\n\r\n# Kythira\r\nx:1\r\n";
    const auto filled = redis_info_fields::fill_info(text);
    // Kythira's own values stay and come first; Redis's other fields follow
    // in its order, each once.
    BOOST_TEST(
        filled.starts_with("# Server\r\nredis_version:7.0.0\r\nos:Linux\r\n"
                           "redis_git_sha1:00000000\r\n"));
    BOOST_TEST(filled.find("\r\nos:0\r\n") == std::string::npos);
    BOOST_TEST(filled.find("\r\nhz:10\r\n") != std::string::npos);
    BOOST_TEST(filled.find("used_cpu_sys:1.000000\r\nused_cpu_user:0.000000\r\n") !=
               std::string::npos);
    BOOST_TEST(filled.ends_with("# Kythira\r\nx:1\r\n"));
    // A section's fields end before its blank line.
    const auto cpu = filled.find("# CPU");
    const auto server_end = filled.rfind("\r\n\r\n", cpu);
    BOOST_TEST(filled.substr(server_end - 40, 40).find("listener0") != std::string::npos);
    // Sections Redis has that the text lacks are not invented.
    BOOST_TEST(filled.find("# Memory") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(client_lines_have_redis_fields_in_redis_order) {
    // Redis 7.4.12's CLIENT INFO, with its values replaced by ours.
    redis_client_info::record r;
    r._id = 7;
    r._addr = "172.17.0.1:53156";
    r._laddr = "172.17.0.2:6379";
    r._fd = 11;
    r._cmd = "client|info";
    r._user = "default";
    BOOST_CHECK_EQUAL(
        redis_client_info::line(r),
        "id=7 addr=172.17.0.1:53156 laddr=172.17.0.2:6379 fd=11 name= age=0 idle=0 flags=N db=0 "
        "sub=0 psub=0 ssub=0 multi=-1 watch=0 qbuf=0 qbuf-free=0 argv-mem=0 multi-mem=0 rbs=0 "
        "rbp=0 obl=0 oll=0 omem=0 tot-mem=0 events=r cmd=client|info user=default redir=-1 "
        "resp=2 lib-name= lib-ver=");
    r._pubsub = true;
    r._multi = true;
    r._multi_count = 2;
    r._blocked = true;
    r._readonly = true;
    r._no_evict = true;
    r._no_touch = true;
    BOOST_CHECK_EQUAL(redis_client_info::flags(r), "PxbreT");
    BOOST_CHECK(redis_client_info::line(r).find(" multi=2 ") != std::string::npos);
    BOOST_CHECK(r.type() == redis_client_info::client_type::pubsub);
}

BOOST_AUTO_TEST_CASE(client_kill_parses_as_redis_does) {
    using redis_client_info::parse_kill;
    const auto none = [](const std::string&) { return false; };
    const auto err = [&](std::vector<std::string> a) {
        auto r = parse_kill(a, none);
        return r.index() == 1 ? std::get<1>(r) : std::string("(filter)");
    };
    BOOST_CHECK_EQUAL(err({"ID", "x"}), "client-id should be greater than 0");
    BOOST_CHECK_EQUAL(err({"ID", "-3"}), "client-id should be greater than 0");
    BOOST_CHECK_EQUAL(err({"MAXAGE", "0"}), "maxage should be greater than 0");
    BOOST_CHECK_EQUAL(err({"MAXAGE", "1.5"}), "maxage is not an integer or out of range");
    BOOST_CHECK_EQUAL(err({"TYPE", "foo"}), "Unknown client type 'foo'");
    BOOST_CHECK_EQUAL(err({"USER", "u"}), "No such user 'u'");
    BOOST_CHECK_EQUAL(err({"SKIPME", "maybe"}), "syntax error");
    BOOST_CHECK_EQUAL(err({"ADDR"}), "(filter)");  // the old form: one address
    BOOST_CHECK_EQUAL(err({"ADDR", "a", "ID"}), "syntax error");
    BOOST_CHECK_EQUAL(err({"FOO", "bar"}), "syntax error");
    auto f = std::get<0>(parse_kill({"type", "SLAVE", "skipme", "no"}, none));
    redis_client_info::record r;
    r._replica = true;
    BOOST_CHECK(f.matches(r, true));
    auto old = std::get<0>(parse_kill({"1.2.3.4:5"}, none));
    BOOST_CHECK(old._old_form && !old._skipme);
    BOOST_CHECK(redis_client_info::valid_name("abc~!"));
    BOOST_CHECK(!redis_client_info::valid_name("a b"));
    BOOST_CHECK_EQUAL(redis_client_info::full_name({"CLIENT", "Info"}), "client|info");
    BOOST_CHECK_EQUAL(redis_client_info::full_name({"GET", "k"}), "get");
}

// MONITOR (task 45): the lines Redis 7.4.12 wrote for the same commands
// (recorded against redis:7.4.12 with the times and address replaced).
BOOST_AUTO_TEST_CASE(monitor_lines_are_redis_lines) {
    namespace m = kythira::redis_monitor;
    const auto at =
        std::chrono::system_clock::time_point{std::chrono::microseconds{1798829065453064}};
    BOOST_CHECK_EQUAL(
        m::line(at, 0, "172.17.0.1:37722", "SET", {"SET", "k", "a b\"\n\x01\xc3\xa9"}),
        "+1798829065.453064 [0 172.17.0.1:37722] \"SET\" \"k\" "
        "\"a b\\\"\\n\\x01\\xc3\\xa9\"\r\n");
    const auto at2 = std::chrono::system_clock::time_point{std::chrono::microseconds{5000007}};
    BOOST_CHECK_EQUAL(m::line(at2, 0, "c:1", "AUTH", {"AUTH", "x", "y"}),
                      "+5.000007 [0 c:1] \"AUTH\" \"(redacted)\" \"(redacted)\"\r\n");
    BOOST_CHECK_EQUAL(m::line(at2, 0, "c:1", "AUTH", {"AUTH", "x"}),
                      "+5.000007 [0 c:1] \"AUTH\" \"(redacted)\"\r\n");
    BOOST_CHECK_EQUAL(
        m::line(at2, 0, "c:1", "HELLO", {"HELLO", "3", "auth", "default", "pw", "SETNAME", "n"}),
        "+5.000007 [0 c:1] \"HELLO\" \"3\" \"auth\" \"(redacted)\" \"(redacted)\" "
        "\"SETNAME\" \"n\"\r\n");
    BOOST_CHECK_EQUAL(m::quote("\t\r\a\b\\\x7f~"), "\"\\t\\r\\a\\b\\\\\\x7f~\"");
    const auto hide = m::redacted(
        "MIGRATE", {"MIGRATE", "h", "1", "", "0", "5", "COPY", "AUTH2", "u", "p", "KEYS", "a"});
    BOOST_CHECK(!hide[7] && hide[8] && hide[9] && !hide[10] && !hide[11]);
    BOOST_CHECK_EQUAL(m::line_time("+1798829065.453064 [0 x] \"PING\"\r\n"), 1798829065453064);
    BOOST_CHECK_EQUAL(m::line_time("junk"), 0);

    // What Redis hides: admin commands and admin subcommands.
    const auto* client = kythira::find_redis_command("CLIENT");
    BOOST_CHECK(m::shown("CLIENT", {"CLIENT", "setname", "n"}, client));
    BOOST_CHECK(!m::shown("CLIENT", {"CLIENT", "kill", "ID", "1"}, client));
    BOOST_CHECK(
        !m::shown("CONFIG", {"CONFIG", "GET", "hz"}, kythira::find_redis_command("CONFIG")));
    BOOST_CHECK(m::shown("ACL", {"ACL", "WHOAMI"}, kythira::find_redis_command("ACL")));
    BOOST_CHECK(!m::shown("MONITOR", {"MONITOR"}, kythira::find_redis_command("MONITOR")));
    BOOST_CHECK(m::shown("GET", {"GET", "k"}, kythira::find_redis_command("GET")));
    BOOST_CHECK(!m::shown("NOSUCH", {"NOSUCH"}, nullptr));
    // What a monitor may still run.
    BOOST_CHECK(m::refused_while_monitoring("GET", kythira::find_redis_command("GET")));
    BOOST_CHECK(m::refused_while_monitoring("PUBLISH", kythira::find_redis_command("PUBLISH")));
    BOOST_CHECK(m::refused_while_monitoring("DBSIZE", kythira::find_redis_command("DBSIZE")));
    BOOST_CHECK(!m::refused_while_monitoring("PING", kythira::find_redis_command("PING")));
    BOOST_CHECK(!m::refused_while_monitoring("SCRIPT", kythira::find_redis_command("SCRIPT")));
    BOOST_CHECK(
        !m::refused_while_monitoring("SUBSCRIBE", kythira::find_redis_command("SUBSCRIBE")));
}

BOOST_AUTO_TEST_CASE(monitor_backlog_keeps_each_collectors_lines) {
    using clock = kythira::redis_monitor::backlog::clock;
    kythira::redis_monitor::backlog b(10, std::chrono::seconds{5});
    const auto t0 = clock::now();
    BOOST_CHECK(!b.any());
    b.put("lost", t0);  // no collector yet
    BOOST_CHECK(b.take("a", 100, t0).empty());
    BOOST_CHECK(b.any());
    b.put("1234", t0);
    b.put("5678", t0);
    BOOST_CHECK(b.take("b", 100, t0).empty());
    b.put("9abc", t0);  // a now holds 12 bytes, past 10: the oldest goes
    BOOST_CHECK_EQUAL(b.dropped(), 1U);
    const auto a = b.take("a", 4, t0);
    BOOST_REQUIRE_EQUAL(a.size(), 1U);
    BOOST_CHECK_EQUAL(a[0], "5678");
    BOOST_CHECK_EQUAL(b.take("a", 100, t0).at(0), "9abc");
    BOOST_CHECK_EQUAL(b.take("b", 100, t0).at(0), "9abc");
    // A collector that stops collecting is dropped after the lease.
    b.take("a", 100, t0 + std::chrono::seconds{6});
    b.put("x", t0 + std::chrono::seconds{6});
    BOOST_CHECK(b.take("a", 100, t0 + std::chrono::seconds{6}).at(0) == "x");
    b.forget("a");
    BOOST_CHECK(!b.any());
}

// DEBUG (task 45): the answers Redis 7.4.12 gave, recorded with
// enable-debug-command yes.
BOOST_AUTO_TEST_CASE(debug_answers_are_redis_answers) {
    namespace d = kythira::redis_debug;
    const std::map<std::string, std::pair<std::string, std::string>> want{
        {"string", {"$11\r\nHello World\r\n", "$11\r\nHello World\r\n"}},
        {"integer", {":12345\r\n", ":12345\r\n"}},
        {"double", {"$5\r\n3.141\r\n", ",3.141\r\n"}},
        {"null", {"$-1\r\n", "_\r\n"}},
        {"array", {"*3\r\n:0\r\n:1\r\n:2\r\n", "*3\r\n:0\r\n:1\r\n:2\r\n"}},
        {"set", {"*3\r\n:0\r\n:1\r\n:2\r\n", "~3\r\n:0\r\n:1\r\n:2\r\n"}},
        {"map",
         {"*6\r\n:0\r\n:0\r\n:1\r\n:1\r\n:2\r\n:0\r\n",
          "%3\r\n:0\r\n#f\r\n:1\r\n#t\r\n:2\r\n#f\r\n"}},
        {"push",
         {"-ERR RESP2 is not supported by this command\r\n",
          "$40\r\nSome real reply following the push reply\r\n>2\r\n$16\r\nserver-cpu-usage\r\n:"
          "42\r\n"}},
        {"verbatim",
         {"$25\r\nThis is a verbatim\nstring\r\n", "=29\r\ntxt:This is a verbatim\nstring\r\n"}},
        {"true", {":1\r\n", "#t\r\n"}},
        {"false", {":0\r\n", "#f\r\n"}},
    };
    for (const auto& [type, replies] : want) {
        BOOST_CHECK_EQUAL(d::protocol_reply(type, 2).value_or("?"), replies.first);
        BOOST_CHECK_EQUAL(d::protocol_reply(type, 3).value_or("?"), replies.second);
    }
    BOOST_CHECK(!d::protocol_reply("x", 2));
    BOOST_CHECK_EQUAL(d::protocol_reply("BIGNUM", 3).value_or("?"),
                      "(1234567999999999999999999999999999999\r\n");
    // Bounds and kinds.
    BOOST_REQUIRE(d::find("SLEEP") != nullptr);
    BOOST_CHECK(d::find("SLEEP")->min == 3 && d::find("SLEEP")->max == 3);
    BOOST_CHECK(d::find("RELOAD")->what == d::kind::refused);
    BOOST_CHECK(d::find("CHANGE-REPL-ID")->what == d::kind::refused);
    BOOST_CHECK(d::find("SET-ACTIVE-EXPIRE")->what == d::kind::inert);
    BOOST_CHECK(d::find("JMAP") == nullptr);
    BOOST_CHECK_EQUAL(d::k_help.size(), 110U);
    // OBJECT's line: Redis's fields; shared integers below 10000.
    const std::int64_t now = 1798833607;
    BOOST_CHECK_EQUAL(d::object_line("embstr", "", 3, 0, now),
                      "Value at:0x0 refcount:1 encoding:embstr serializedlength:3 lru:" +
                          std::to_string(now & 0xFFFFFF) + " lru_seconds_idle:0");
    BOOST_CHECK_EQUAL(d::object_line("int", "123", 2, 5, now),
                      "Value at:0x0 refcount:2147483647 encoding:int serializedlength:2 lru:0 "
                      "lru_seconds_idle:" +
                          std::to_string(now & 0xFFFFFF));
    BOOST_CHECK(d::object_line("int", "10000", 3, 0, now).find("refcount:1 ") != std::string::npos);
}
