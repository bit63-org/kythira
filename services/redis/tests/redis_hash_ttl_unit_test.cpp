// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_hash_ttl_unit_test.cpp
/// @brief Hash field expiry (.kiro/specs/redis-general-data-types/ task 42):
///        golden/redis/hash_ttl_vectors.txt (Redis 7.4's own answers, in
///        RESP2 and RESP3, to seeded runs of HSET, HEXPIRE, HPEXPIRE,
///        HEXPIREAT, HPEXPIREAT, HPERSIST, HINCRBY, HDEL and the reads)
///        replayed through the memory store, golden/redis/hash_ex_vectors.txt
///        (Redis 8.0's HGETDEL, HGETEX and HSETEX) the same way, then deadlines surviving a
///        snapshot, fields vanishing at their deadline, the leader's field
///        sweep, and the records waiting for format level 13.

#define BOOST_TEST_MODULE redis_hash_ttl_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#ifndef KYTHIRA_REDIS_GOLDEN_DIR
#error "KYTHIRA_REDIS_GOLDEN_DIR must name services/redis/tests/golden/redis"
#endif

namespace {

using namespace kythira;
using sm_type = redis_kv_state_machine<std::uint64_t>;

const std::string k_max_bytes = "1000000";
const std::string k_max_count = "1000";

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;
    std::uint64_t now = 1000;

    explicit fixture(std::uint16_t level = k_redis_hash_ttl_level) {
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++index);
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", level}), ++index);
    }

    auto exec(redis_command_id id, std::vector<std::string> args) -> redis_reply {
        redis_kv_exec_command c;
        c._key = args[0];
        c._command_id = static_cast<std::uint16_t>(id);
        c._now_ms = now;
        c._args = std::move(args);
        return decode_redis_reply(sm.apply(encode_redis_kv_command(c), ++index));
    }

    /// One call as the front end sends it on.
    auto run(const std::vector<std::string>& argv) -> redis_reply {
        const auto* info = find_redis_command(argv[0]);
        BOOST_REQUIRE(info != nullptr);
        const auto id = static_cast<redis_command_id>(info->id);
        const auto& key = argv[1];
        if (redis_hash_detail::is_hash_field_expiry_write(id)) {
            return exec(id, std::vector<std::string>(argv.begin() + 1, argv.end()));
        }
        if (id == redis_command_id::hdel) {
            return exec(id, std::vector<std::string>(argv.begin() + 1, argv.end()));
        }
        if (id == redis_command_id::hset || id == redis_command_id::hincrby ||
            id == redis_command_id::rpush || redis_hash_detail::is_hash_setex(id)) {
            std::vector<std::string> args{key, k_max_bytes, k_max_count};
            args.insert(args.end(), argv.begin() + 2, argv.end());
            return exec(id, std::move(args));
        }
        const std::vector<std::string> args(argv.begin() + 2, argv.end());
        return sm.evaluate_read(id, key, args, now);
    }
};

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

auto printable(const std::string& s) -> std::string {
    std::string out;
    for (const char c : s) {
        if (c >= 0x20 && c < 0x7f) {
            out.push_back(c);
        } else {
            static constexpr char k_hex[] = "0123456789abcdef";
            out += "\\x";
            out.push_back(k_hex[(static_cast<unsigned char>(c) >> 4) & 15]);
            out.push_back(k_hex[static_cast<unsigned char>(c) & 15]);
        }
    }
    return out;
}

/// A rendered HKEYS or HGETALL reply (a header line, then bulk strings)
/// with its fields in byte order.
auto canonical(const std::string& wire, bool pairs) -> std::string {
    const auto header_end = wire.find("\r\n");
    if (header_end == std::string::npos || (wire[0] != '*' && wire[0] != '%')) {
        return wire;
    }
    std::vector<std::string> items;
    for (std::size_t at = header_end + 2; at < wire.size();) {
        const auto end = wire.find("\r\n", at);
        const auto len = std::stoul(wire.substr(at + 1, end - at - 1));
        items.push_back(wire.substr(at, end + 2 + len + 2 - at));
        at = end + 2 + len + 2;
    }
    std::vector<std::string> units;
    for (std::size_t i = 0; i < items.size(); i += pairs ? 2 : 1) {
        units.push_back(pairs && i + 1 < items.size() ? items[i] + items[i + 1] : items[i]);
    }
    std::ranges::sort(units);
    auto out = wire.substr(0, header_end + 2);
    for (const auto& u : units) {
        out += u;
    }
    return out;
}

auto codes(std::initializer_list<std::int64_t> v) -> redis_reply {
    std::vector<redis_reply> out;
    for (const auto c : v) {
        out.push_back(redis_reply::integer(c));
    }
    return redis_reply::array(std::move(out));
}

}  // namespace

namespace {

/// Replays one vectors file (hash_ttl_vectors.txt's format) and checks it
/// held `want_cases` cases.
void replay(const std::string& file, std::size_t want_cases, std::size_t min_calls) {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/" + file);
    BOOST_REQUIRE(in);
    std::optional<fixture> f;
    std::string line;
    std::vector<std::string> argv;
    redis_reply reply;
    std::size_t calls = 0;
    std::size_t cases = 0;
    std::size_t mismatches = 0;
    const auto check = [&](int version, const std::string& recorded) {
        auto got = render_redis_reply(reply, version);
        auto want = recorded;
        // Kythira keeps a hash's fields in byte order, Redis in insertion
        // or deadline order (doc/redis-gateway.md): compare the sets.
        if (argv[0] == "HKEYS" || argv[0] == "HGETALL") {
            got = canonical(got, argv[0] == "HGETALL");
            want = canonical(want, argv[0] == "HGETALL");
        }
        if (got != want && ++mismatches <= 20) {
            std::string call;
            for (const auto& a : argv) {
                call += printable(a) + " ";
            }
            BOOST_ERROR("case " << cases << " RESP" << version << ": " << call << "-> "
                                << printable(got) << " want " << printable(want));
        }
    };
    while (std::getline(in, line)) {
        if (line.starts_with("N ")) {
            f.emplace();
            f->now = std::stoull(line.substr(2));
            ++cases;
        } else if (line.starts_with("C ")) {
            argv.clear();
            std::istringstream words(line.substr(2));
            for (std::string w; words >> w;) {
                argv.push_back(unhex(w));
            }
            reply = f->run(argv);
            ++calls;
        } else if (line.starts_with("R2 ")) {
            check(2, unhex(line.substr(3)));
        } else if (line.starts_with("R3 ")) {
            check(3, unhex(line.substr(3)));
        }
    }
    BOOST_CHECK_EQUAL(mismatches, 0U);
    BOOST_CHECK_EQUAL(cases, want_cases);
    BOOST_CHECK_GT(calls, min_calls);
}

}  // namespace

BOOST_AUTO_TEST_CASE(answers_match_redis_7_4) {
    replay("hash_ttl_vectors.txt", 600, 4000);
}

// Redis 8's HGETDEL, HGETEX and HSETEX, beside HSET, HPEXPIRE and the reads.
BOOST_AUTO_TEST_CASE(answers_match_redis_8_0) {
    replay("hash_ex_vectors.txt", 600, 4000);
}

BOOST_FIXTURE_TEST_CASE(a_field_vanishes_at_its_deadline, fixture) {
    BOOST_CHECK(run({"HSET", "h", "a", "1", "b", "2"}) == redis_reply::integer(2));
    BOOST_CHECK(run({"HPEXPIRE", "h", "500", "FIELDS", "1", "a"}) == codes({1}));
    BOOST_CHECK(run({"HPTTL", "h", "FIELDS", "2", "a", "b"}) == codes({500, -1}));
    now = 1499;
    BOOST_CHECK(run({"HLEN", "h"}) == redis_reply::integer(2));
    now = 1500;
    BOOST_CHECK(run({"HLEN", "h"}) == redis_reply::integer(1));
    BOOST_CHECK(run({"HGET", "h", "a"}) == redis_reply::null());
    BOOST_CHECK(run({"HPTTL", "h", "FIELDS", "1", "a"}) == codes({-2}));
    // The last field going takes the key with it.
    BOOST_CHECK(run({"HPEXPIRE", "h", "10", "FIELDS", "1", "b"}) == codes({1}));
    now = 1510;
    BOOST_CHECK(run({"EXISTS", "h"}) == redis_reply::integer(0));
    BOOST_CHECK(run({"TYPE", "h"}) == redis_reply::simple("none"));
}

BOOST_FIXTURE_TEST_CASE(hset_clears_a_deadline_and_hincrby_keeps_it, fixture) {
    (void)run({"HSET", "h", "a", "1", "b", "2"});
    (void)run({"HPEXPIREAT", "h", "9000", "FIELDS", "2", "a", "b"});
    BOOST_CHECK(run({"HSET", "h", "a", "1"}) == redis_reply::integer(0));
    BOOST_CHECK(run({"HINCRBY", "h", "b", "5"}) == redis_reply::integer(7));
    BOOST_CHECK(run({"HPEXPIRETIME", "h", "FIELDS", "2", "a", "b"}) == codes({-1, 9000}));
}

BOOST_FIXTURE_TEST_CASE(deadlines_survive_a_snapshot, fixture) {
    (void)run({"HSET", "h", "a", "1", "b", "2", "c", "3"});
    (void)run({"HPEXPIREAT", "h", "9000", "FIELDS", "1", "b"});
    (void)run({"HPEXPIREAT", "h", "5000", "FIELDS", "1", "c"});
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    const std::vector<std::string> args{"FIELDS", "3", "a", "b", "c"};
    BOOST_CHECK(copy.evaluate_read(redis_command_id::hpexpiretime, "h", args, now) ==
                codes({-1, 9000, 5000}));
    BOOST_CHECK(copy.evaluate_read(redis_command_id::hlen, "h", {}, 6000) ==
                redis_reply::integer(2));
    BOOST_CHECK(copy.get_state() == sm.get_state());
}

BOOST_AUTO_TEST_CASE(field_expiry_waits_for_level_13) {
    fixture f(k_redis_hash_ttl_level - 1);
    (void)f.run({"HSET", "h", "a", "1"});
    for (const auto id : {redis_command_id::hpexpire, redis_command_id::hpersist,
                          redis_command_id::kythira_hexpired, redis_command_id::hgetdel,
                          redis_command_id::hgetex, redis_command_id::hsetex}) {
        redis_kv_exec_command c;
        c._key = "h";
        c._command_id = static_cast<std::uint16_t>(id);
        c._now_ms = f.now;
        switch (id) {
            case redis_command_id::hpersist:
            case redis_command_id::hgetdel:
                c._args = {"h", "FIELDS", "1", "a"};
                break;
            case redis_command_id::kythira_hexpired:
                c._args = {"h", "500", "a"};
                break;
            case redis_command_id::hgetex:
                c._args = {"h", "PX", "500", "FIELDS", "1", "a"};
                break;
            case redis_command_id::hsetex:
                c._args = {"h", k_max_bytes, k_max_count, "PX", "500", "FIELDS", "1", "a", "2"};
                break;
            default:
                c._args = {"h", "500", "FIELDS", "1", "a"};
        }
        BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                    redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    }
    BOOST_CHECK(f.run({"HPTTL", "h", "FIELDS", "1", "a"}) == codes({-1}));
    BOOST_CHECK(redis_command_needs_hash_ttl_level(
        static_cast<std::uint16_t>(redis_command_id::hexpireat)));
    BOOST_CHECK(
        !redis_command_needs_hash_ttl_level(static_cast<std::uint16_t>(redis_command_id::httl)));
}

// The leader's sweep: it collects fields past their deadline, and its
// record deletes each only if the deadline still is the one it saw.
BOOST_FIXTURE_TEST_CASE(the_field_sweep_deletes_only_what_it_saw, fixture) {
    (void)run({"HSET", "h", "a", "1", "b", "2", "c", "3"});
    (void)run({"HPEXPIREAT", "h", "1500", "FIELDS", "2", "a", "b"});
    (void)run({"HSET", "k", "x", "1"});
    (void)run({"HPEXPIREAT", "k", "1400", "FIELDS", "1", "x"});
    BOOST_CHECK(sm.collect_expired_fields(1399, 10).empty());
    const auto swept = sm.collect_expired_fields(1500, 10);
    BOOST_REQUIRE_EQUAL(swept.size(), 3U);
    BOOST_CHECK_EQUAL(swept[0]._key, "h");
    BOOST_CHECK_EQUAL(swept[0]._field, "a");
    BOOST_CHECK_EQUAL(swept[0]._deadline, 1500U);
    BOOST_CHECK_EQUAL(swept[2]._key, "k");
    BOOST_CHECK_EQUAL(sm.collect_expired_fields(1500, 2).size(), 2U);
    // An HSET after the collection keeps b (and, writing what a reader
    // sees, drops a itself).
    now = 1600;
    (void)run({"HSET", "h", "b", "9"});
    BOOST_CHECK(exec(redis_command_id::kythira_hexpired, {"h", "1500", "a", "1500", "b"}) ==
                redis_reply::integer(0));
    BOOST_CHECK(run({"HGETALL", "h"}) ==
                redis_reply::map({redis_reply::bulk("b"), redis_reply::bulk("9"),
                                  redis_reply::bulk("c"), redis_reply::bulk("3")}));
    BOOST_CHECK(sm.lookup("h")->_hash->size() == 2U);
    // Untouched, the sweep deletes what it saw.
    (void)run({"HSET", "h", "d", "4"});
    (void)run({"HPEXPIREAT", "h", "1700", "FIELDS", "1", "d"});
    now = 1800;
    BOOST_CHECK(exec(redis_command_id::kythira_hexpired, {"h", "1700", "d"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(sm.lookup("h")->_hash->size() == 2U);
    // A deadline the sweep did not see, or not yet passed, stays.
    (void)run({"HPEXPIREAT", "h", "5000", "FIELDS", "1", "c"});
    BOOST_CHECK(exec(redis_command_id::kythira_hexpired, {"h", "1500", "c"}) ==
                redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::kythira_hexpired, {"h", "5000", "c"}) ==
                redis_reply::integer(0));
    // The last field takes the key; a key of another type is left alone.
    BOOST_CHECK(exec(redis_command_id::kythira_hexpired, {"k", "1400", "x"}) ==
                redis_reply::integer(1));
    BOOST_CHECK(sm.lookup("k") == nullptr);
    (void)exec(redis_command_id::set, {"s", "v"});
    BOOST_CHECK(exec(redis_command_id::kythira_hexpired, {"s", "1400", "x"}) ==
                redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::kythira_hexpired, {"h", "1500"}).is_error());
    // No client may send it.
    const auto* info = find_redis_command("KYTHIRA.HEXPIRED");
    BOOST_REQUIRE(info != nullptr);
    BOOST_CHECK(info->status == redis_command_status::internal);
}
