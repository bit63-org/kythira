// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_stream_group_exec_unit_test.cpp
/// @brief Stream consumer groups in the memory store (.kiro/specs/
///        redis-general-data-types/ task 40, Requirement 40): XGROUP,
///        XREADGROUP, XACK, XCLAIM and XAUTOCLAIM as records applied at
///        command time, XPENDING and XINFO answered from the group state,
///        groups through snapshots and KYTHIRA.INSTALL, and the level-10
///        gate.
///
/// Every command time here is fixed, so delivery times, idle times and
/// the claim thresholds are exact. The answers are Redis 7.4's for the
/// same commands (checked against Redis 7.4.12, whose own clock moves,
/// by comparing everything but the times).

#define BOOST_TEST_MODULE redis_stream_group_exec_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_install_exec.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>
#include <kythira/redis/redis_stream_exec.hpp>
#include <kythira/redis/redis_stream_group_exec.hpp>

#include <cstdint>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {

using namespace kythira;
using sm_type = redis_kv_state_machine<std::uint64_t>;
using redis_reply_list = std::vector<redis_reply>;

constexpr std::uint64_t k_max_bytes = 1000000;
constexpr std::uint64_t k_max_count = 1000;

auto error(std::string text) -> redis_reply {
    return redis_reply::error(std::move(text));
}

auto bulk(std::string text) -> redis_reply {
    return redis_reply::bulk(std::move(text));
}

auto integer(std::int64_t v) -> redis_reply {
    return redis_reply::integer(v);
}

auto entry(const std::string& id, std::vector<std::string> fields) -> redis_reply {
    redis_reply_list f;
    for (auto& x : fields) {
        f.push_back(bulk(std::move(x)));
    }
    return redis_reply::array({bulk(id), redis_reply::array(std::move(f))});
}

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;

    explicit fixture(std::uint16_t level = k_redis_stream_group_level) {
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++index);
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", level}), ++index);
    }

    auto apply(redis_command_id id, std::vector<std::string> args, std::uint64_t now)
        -> redis_reply {
        const auto keys = redis_exec_keys(id, args);
        redis_kv_exec_command c;
        c._key = keys.empty() ? std::string{} : keys.front();
        c._command_id = static_cast<std::uint16_t>(id);
        c._now_ms = now;
        c._mutable_keys = std::vector<std::byte>(keys.size(), std::byte{0});
        c._args = std::move(args);
        return decode_redis_reply(sm.apply(encode_redis_kv_command(c), ++index));
    }

    /// A whole client command as the front end turns it into a record and
    /// the log applies it at command time `now`.
    auto run(std::vector<std::string> argv, std::uint64_t now = 1000) -> redis_reply {
        using namespace redis_stream_group_detail;
        const auto id = static_cast<redis_command_id>(find_redis_command(argv[0])->id);
        std::vector<std::string> args;
        switch (id) {
            case redis_command_id::xgroup: {
                if (auto answered = xgroup_precheck(argv)) {
                    return *answered;
                }
                auto built = xgroup_args(argv, k_max_bytes, k_max_count);
                if (auto* refusal = std::get_if<redis_reply>(&built)) {
                    return *refusal;
                }
                args = std::get<std::vector<std::string>>(std::move(built));
                break;
            }
            case redis_command_id::xreadgroup: {
                auto parsed = parse_xreadgroup(argv);
                if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                    return *refusal;
                }
                args =
                    xreadgroup_args(std::get<xreadgroup_query>(parsed), k_max_bytes, k_max_count);
                break;
            }
            case redis_command_id::xack:
                args = xack_args(argv);
                break;
            case redis_command_id::xclaim:
                args = xclaim_args(argv, k_max_bytes, k_max_count);
                break;
            case redis_command_id::xautoclaim: {
                auto built = xautoclaim_args(argv, k_max_bytes, k_max_count);
                if (auto* refusal = std::get_if<redis_reply>(&built)) {
                    return *refusal;
                }
                args = std::get<std::vector<std::string>>(std::move(built));
                break;
            }
            default: {
                auto built = redis_stream_detail::write_args(id, argv, k_max_bytes, k_max_count);
                if (auto* refusal = std::get_if<redis_reply>(&built)) {
                    return *refusal;
                }
                args = std::get<std::vector<std::string>>(std::move(built));
            }
        }
        return apply(id, std::move(args), now);
    }

    /// A read at `now`: XINFO's arguments from the subcommand, XPENDING's
    /// from the key.
    auto read(std::vector<std::string> argv, std::uint64_t now = 1000) -> redis_reply {
        const auto id = static_cast<redis_command_id>(find_redis_command(argv[0])->id);
        const bool xinfo = id == redis_command_id::xinfo;
        std::vector<std::string> args(argv.begin() + 1, argv.end());
        return sm.evaluate_read(id, argv[xinfo ? 2 : 1], args, now);
    }

    [[nodiscard]] auto stream(const std::string& key) const -> const redis_stream& {
        return *sm.lookup(key)->_stream;
    }
};

const auto ok = redis_reply::simple("OK");

}  // namespace

BOOST_FIXTURE_TEST_CASE(groups_are_made_read_and_acknowledged, fixture) {
    BOOST_CHECK(run({"XGROUP", "CREATE", "s", "g", "$"}) ==
                error("ERR The XGROUP subcommand requires the key to exist. Note that for "
                      "CREATE you may want to use the MKSTREAM option to create an empty "
                      "stream automatically."));
    BOOST_CHECK(run({"XGROUP", "CREATE", "s", "g", "$", "MKSTREAM"}) == ok);
    BOOST_CHECK(run({"XGROUP", "CREATE", "s", "g", "$"}) ==
                error("BUSYGROUP Consumer Group name already exists"));
    (void)run({"XADD", "s", "1-0", "f", "a"});
    (void)run({"XADD", "s", "2-0", "f", "b"});

    // New entries: delivered at command time and pending for alice.
    BOOST_CHECK(run({"XREADGROUP", "GROUP", "g", "alice", "STREAMS", "s", ">"}, 5000) ==
                redis_reply::array({redis_reply::array(
                    {bulk("s"),
                     redis_reply::array({entry("1-0", {"f", "a"}), entry("2-0", {"f", "b"})})})}));
    BOOST_CHECK(run({"XREADGROUP", "GROUP", "g", "alice", "STREAMS", "s", ">"}, 5000) ==
                redis_reply::null_array());
    BOOST_CHECK(
        read({"XPENDING", "s", "g"}) ==
        redis_reply::array({integer(2), bulk("1-0"), bulk("2-0"),
                            redis_reply::array({redis_reply::array({bulk("alice"), bulk("2")})})}));
    // The idle time is the read's time less the delivery's.
    BOOST_CHECK(read({"XPENDING", "s", "g", "-", "+", "10"}, 5750) ==
                redis_reply::array(
                    {redis_reply::array({bulk("1-0"), bulk("alice"), integer(750), integer(1)}),
                     redis_reply::array({bulk("2-0"), bulk("alice"), integer(750), integer(1)})}));
    BOOST_CHECK(read({"XPENDING", "s", "g", "IDLE", "751", "-", "+", "10"}, 5750) ==
                redis_reply::array({}));

    // History: the consumer's own pending entries, counted again.
    BOOST_CHECK(
        run({"XREADGROUP", "GROUP", "g", "alice", "COUNT", "1", "STREAMS", "s", "0"}, 6000) ==
        redis_reply::array(
            {redis_reply::array({bulk("s"), redis_reply::array({entry("1-0", {"f", "a"})})})}));
    BOOST_CHECK(read({"XPENDING", "s", "g", "-", "1-0", "1"}, 6000) ==
                redis_reply::array(
                    {redis_reply::array({bulk("1-0"), bulk("alice"), integer(0), integer(2)})}));

    BOOST_CHECK(run({"XACK", "s", "g", "1-0", "9-9"}) == integer(1));
    BOOST_CHECK(run({"XACK", "s", "g", "1-0"}) == integer(0));
    BOOST_CHECK(run({"XACK", "s", "nope", "2-0"}) == integer(0));
    BOOST_CHECK(run({"XACK", "s", "g", "bad"}) ==
                error("ERR Invalid stream ID specified as stream command argument"));
    const auto& g = *stream("s").group("g");
    BOOST_CHECK_EQUAL(g._pel.size(), 1U);
    BOOST_CHECK(g._last_id == (redis_stream_id{2, 0}));
    BOOST_CHECK_EQUAL(g._entries_read, 2);
    BOOST_CHECK_EQUAL(g._consumers.at("alice")._seen_time, 6000);
    BOOST_CHECK_EQUAL(g._consumers.at("alice")._active_time, 5000);
}

BOOST_FIXTURE_TEST_CASE(claims_follow_the_idle_time, fixture) {
    (void)run({"XGROUP", "CREATE", "s", "g", "0", "MKSTREAM"});
    for (const auto* id : {"1-0", "2-0", "3-0"}) {
        (void)run({"XADD", "s", id, "f", "v"});
    }
    (void)run({"XREADGROUP", "GROUP", "g", "a", "STREAMS", "s", ">"}, 1000);
    // Not idle long enough yet.
    BOOST_CHECK(run({"XCLAIM", "s", "g", "b", "500", "1-0"}, 1400) == redis_reply::array({}));
    BOOST_CHECK(run({"XCLAIM", "s", "g", "b", "500", "1-0"}, 1500) ==
                redis_reply::array({entry("1-0", {"f", "v"})}));
    // JUSTID does not count a delivery; RETRYCOUNT sets the count.
    BOOST_CHECK(run({"XCLAIM", "s", "g", "c", "0", "1-0", "JUSTID"}, 1600) ==
                redis_reply::array({bulk("1-0")}));
    (void)run({"XCLAIM", "s", "g", "c", "0", "2-0", "RETRYCOUNT", "7", "IDLE", "300"}, 1700);
    BOOST_CHECK(read({"XPENDING", "s", "g", "-", "+", "10"}, 2000) ==
                redis_reply::array(
                    {redis_reply::array({bulk("1-0"), bulk("c"), integer(400), integer(2)}),
                     redis_reply::array({bulk("2-0"), bulk("c"), integer(600), integer(7)}),
                     redis_reply::array({bulk("3-0"), bulk("a"), integer(1000), integer(1)})}));

    // XAUTOCLAIM scans from the start, drops deleted entries and answers
    // the next cursor.
    (void)run({"XDEL", "s", "2-0"});
    BOOST_CHECK(run({"XAUTOCLAIM", "s", "g", "d", "900", "0", "COUNT", "1"}, 2000) ==
                redis_reply::array(
                    {bulk("3-0"), redis_reply::array({}), redis_reply::array({bulk("2-0")})}));
    BOOST_CHECK(run({"XAUTOCLAIM", "s", "g", "d", "900", "3-0"}, 2000) ==
                redis_reply::array({bulk("0-0"), redis_reply::array({entry("3-0", {"f", "v"})}),
                                    redis_reply::array({})}));
    BOOST_CHECK(run({"XAUTOCLAIM", "s", "g", "d", "0", "0", "COUNT", "0"}) ==
                error("ERR COUNT must be > 0"));
    BOOST_CHECK_EQUAL(stream("s").group("g")->_pel.size(), 2U);
}

// Each group and consumer is a map (RESP2 writes it flat).
BOOST_FIXTURE_TEST_CASE(info_describes_groups_and_consumers, fixture) {
    (void)run({"XADD", "s", "1-0", "f", "v"});
    (void)run({"XADD", "s", "2-0", "f", "v"});
    (void)run({"XGROUP", "CREATE", "s", "g", "0"});
    (void)run({"XGROUP", "CREATE", "s", "h", "$", "ENTRIESREAD", "2"});
    BOOST_CHECK(run({"XGROUP", "CREATECONSUMER", "s", "g", "idle"}, 1000) == integer(1));
    BOOST_CHECK(run({"XGROUP", "CREATECONSUMER", "s", "g", "idle"}, 1000) == integer(0));
    (void)run({"XREADGROUP", "GROUP", "g", "a", "COUNT", "1", "STREAMS", "s", ">"}, 2000);
    BOOST_CHECK(
        read({"XINFO", "GROUPS", "s"}) ==
        redis_reply::array(
            {redis_reply::map({bulk("name"), bulk("g"), bulk("consumers"), integer(2),
                               bulk("pending"), integer(1), bulk("last-delivered-id"), bulk("1-0"),
                               bulk("entries-read"), integer(1), bulk("lag"), integer(1)}),
             redis_reply::map({bulk("name"), bulk("h"), bulk("consumers"), integer(0),
                               bulk("pending"), integer(0), bulk("last-delivered-id"), bulk("2-0"),
                               bulk("entries-read"), integer(2), bulk("lag"), integer(0)})}));
    BOOST_CHECK(
        read({"XINFO", "CONSUMERS", "s", "g"}, 3000) ==
        redis_reply::array(
            {redis_reply::map({bulk("name"), bulk("a"), bulk("pending"), integer(1), bulk("idle"),
                               integer(1000), bulk("inactive"), integer(1000)}),
             redis_reply::map({bulk("name"), bulk("idle"), bulk("pending"), integer(0),
                               bulk("idle"), integer(2000), bulk("inactive"), integer(-1)})}));
    BOOST_CHECK(read({"XINFO", "CONSUMERS", "s", "none"}) ==
                error("NOGROUP No such consumer group 'none' for key name 's'"));
    // DELCONSUMER answers the pending entries it dropped.
    BOOST_CHECK(run({"XGROUP", "DELCONSUMER", "s", "g", "a"}) == integer(1));
    BOOST_CHECK(read({"XPENDING", "s", "g"}) ==
                redis_reply::array({integer(0), redis_reply::null(), redis_reply::null(),
                                    redis_reply::null_array()}));
    BOOST_CHECK(run({"XGROUP", "DESTROY", "s", "h"}) == integer(1));
    BOOST_CHECK(run({"XGROUP", "DESTROY", "s", "h"}) == integer(0));
    BOOST_CHECK_EQUAL(stream("s").groups().size(), 1U);
}

// Groups live in the stream value: a snapshot and KYTHIRA.INSTALL carry
// them whole, and the stream's bytes count them.
BOOST_FIXTURE_TEST_CASE(groups_survive_snapshots_and_installs, fixture) {
    (void)run({"XADD", "s", "1-0", "f", "v"});
    (void)run({"XADD", "s", "2-0", "f", "v"});
    const auto bare = stream("s").bytes();
    (void)run({"XGROUP", "CREATE", "s", "g", "0"});
    (void)run({"XGROUP", "CREATE", "s", "h", "$"});
    (void)run({"XREADGROUP", "GROUP", "g", "a", "STREAMS", "s", ">"}, 2000);
    (void)run({"XCLAIM", "s", "g", "b", "0", "2-0"}, 3000);
    BOOST_CHECK_GT(stream("s").bytes(), bare);

    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    const auto& restored = *copy.lookup("s")->_stream;
    BOOST_REQUIRE_EQUAL(restored.groups().size(), 2U);
    for (const auto& [name, g] : stream("s").groups()) {
        BOOST_CHECK(*restored.group(name) == *g);
    }
    BOOST_CHECK_EQUAL(restored.bytes(), stream("s").bytes());

    const auto args = make_redis_install_args("s", *sm.lookup("s"));
    auto installed = redis_install_detail::make_entry<redis_kv_value_entry>(
        args[1], 0, args.begin() + 3, args.end());
    BOOST_REQUIRE(installed);
    BOOST_REQUIRE_EQUAL(installed->_stream->groups().size(), 2U);
    BOOST_CHECK(*installed->_stream->group("g") == *stream("s").group("g"));
    BOOST_CHECK(redis_exec_installs_stream_groups(
        static_cast<std::uint16_t>(redis_command_id::kythira_install), args));
}

// Below level 10 an older replica could not hold a group: every group
// record and every install of a grouped stream is refused before the gate.
BOOST_AUTO_TEST_CASE(group_records_wait_for_level_10) {
    fixture f(k_redis_stream_level);
    (void)f.run({"XADD", "s", "1-0", "f", "v"});
    BOOST_REQUIRE(f.sm.lookup("s") != nullptr);
    redis_kv_exec_command c;
    c._key = "s";
    c._command_id = static_cast<std::uint16_t>(redis_command_id::xgroup);
    c._now_ms = 1;
    c._mutable_keys = {std::byte{0}};
    c._args = {"s", "DESTROY", "g"};
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));

    fixture grouped;
    (void)grouped.run({"XADD", "s", "1-0", "f", "v"});
    (void)grouped.run({"XGROUP", "CREATE", "s", "g", "0"});
    c._command_id = static_cast<std::uint16_t>(redis_command_id::kythira_install);
    c._args = make_redis_install_args("t", *grouped.sm.lookup("s"));
    c._key = "t";
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    BOOST_CHECK(f.sm.lookup("t") == nullptr);
    // A stream without groups still installs at level 9.
    c._args = make_redis_install_args("t", *f.sm.lookup("s"));
    BOOST_CHECK(!redis_exec_installs_stream_groups(c._command_id, c._args));
}
