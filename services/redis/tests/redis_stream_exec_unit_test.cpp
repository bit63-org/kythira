// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_stream_exec_unit_test.cpp
/// @brief Streams in the memory store (.kiro/specs/redis-general-data-types/
///        task 39, Requirement 40): XADD's IDs from command time, the
///        argument checks in Redis's order, XRANGE/XREVRANGE/XLEN, XDEL
///        and XSETID metadata, exact and chunk-boundary trimming (D13),
///        snapshots, KYTHIRA.INSTALL and the level-9 gate.
///
/// Expected answers for the commands Redis decides the same way were
/// taken from Redis 7.4 given the same commands in the same order.

#define BOOST_TEST_MODULE redis_stream_exec_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_install_exec.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_stream_exec.hpp>

#include <cstdint>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {

using namespace kythira;
using sm_type = redis_kv_state_machine<std::uint64_t>;

constexpr std::uint64_t k_max_bytes = 1000000;
constexpr std::uint64_t k_max_count = 1000;

auto make_exec(redis_command_id id, std::vector<std::string> args, std::uint64_t now)
    -> std::vector<std::byte> {
    redis_kv_exec_command c;
    c._key = args.empty() ? "" : args[0];
    c._command_id = static_cast<std::uint16_t>(id);
    c._now_ms = now;
    c._mutable_keys = {std::byte{0}};
    c._args = std::move(args);
    return encode_redis_kv_command(c);
}

auto error(std::string text) -> redis_reply {
    return redis_reply::error(std::move(text));
}

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;
    std::uint64_t max_count = k_max_count;

    explicit fixture(std::uint16_t level = k_redis_stream_level) {
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++index);
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", level}), ++index);
    }

    /// A whole client command as the front end turns it into a record and
    /// the log applies it at command time `now`.
    auto run(std::vector<std::string> argv, std::uint64_t now = 1000) -> redis_reply {
        const auto id = static_cast<redis_command_id>(find_redis_command(argv[0])->id);
        auto built = redis_stream_detail::write_args(id, argv, k_max_bytes, max_count);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return *refusal;
        }
        return decode_redis_reply(sm.apply(
            make_exec(id, std::get<std::vector<std::string>>(std::move(built)), now), ++index));
    }

    auto read(std::vector<std::string> argv) -> redis_reply {
        const auto id = static_cast<redis_command_id>(find_redis_command(argv[0])->id);
        std::vector<std::string> args(argv.begin() + 2, argv.end());
        return sm.evaluate_read(id, argv[1], args, 1000);
    }

    [[nodiscard]] auto stream(const std::string& key) const -> const redis_stream& {
        return *sm.lookup(key)->_stream;
    }
};

auto entry(const std::string& id, std::vector<std::string> fields) -> redis_reply {
    std::vector<redis_reply> f;
    for (auto& x : fields) {
        f.push_back(redis_reply::bulk(std::move(x)));
    }
    return redis_reply::array({redis_reply::bulk(id), redis_reply::array(std::move(f))});
}

}  // namespace

BOOST_FIXTURE_TEST_CASE(ids_come_from_command_time_and_only_grow, fixture) {
    BOOST_CHECK(run({"XADD", "s", "*", "f", "v"}, 1000) == redis_reply::bulk("1000-0"));
    BOOST_CHECK(run({"XADD", "s", "*", "f", "v"}, 1000) == redis_reply::bulk("1000-1"));
    // A clock behind the last ID keeps counting on from it.
    BOOST_CHECK(run({"XADD", "s", "*", "f", "v"}, 999) == redis_reply::bulk("1000-2"));
    BOOST_CHECK(run({"XADD", "s", "*", "f", "v"}, 2000) == redis_reply::bulk("2000-0"));
    BOOST_CHECK(read({"XLEN", "s"}) == redis_reply::integer(4));
    BOOST_CHECK(read({"TYPE", "s"}) == redis_reply::simple("stream"));
    BOOST_CHECK(read({"OBJECT", "s", "ENCODING"}) == redis_reply::bulk("stream"));
}

BOOST_FIXTURE_TEST_CASE(explicit_ids_and_argument_errors, fixture) {
    BOOST_CHECK(run({"XADD", "s", "5-5", "f", "v"}) == redis_reply::bulk("5-5"));
    BOOST_CHECK(run({"XADD", "s", "5-*", "f", "v"}) == redis_reply::bulk("5-6"));
    BOOST_CHECK(run({"XADD", "s", "6-*", "a", "b"}) == redis_reply::bulk("6-0"));
    BOOST_CHECK(run({"XADD", "s", "5-9", "f", "v"}) ==
                error("ERR The ID specified in XADD is equal or smaller than the target stream "
                      "top item"));
    BOOST_CHECK(run({"XADD", "s", "0-0", "f", "v"}) ==
                error("ERR The ID specified in XADD must be greater than 0-0"));
    BOOST_CHECK(run({"XADD", "t", "NOMKSTREAM", "*", "f", "v"}) == redis_reply::null());
    BOOST_CHECK(sm.lookup("t") == nullptr);
    BOOST_CHECK(run({"XADD", "s", "*", "f"}) ==
                error("ERR wrong number of arguments for 'xadd' command"));
    BOOST_CHECK(run({"XADD", "s", "MAXLEN", "1", "MINID", "1", "*", "f", "v"}) ==
                error("ERR syntax error, MAXLEN and MINID options at the same time are not "
                      "compatible"));
    BOOST_CHECK(run({"XADD", "s", "MAXLEN", "-1", "*", "f", "v"}) ==
                error("ERR The MAXLEN argument must be >= 0."));
    BOOST_CHECK(run({"XADD", "s", "MAXLEN", "*", "f", "v"}) ==
                error("ERR value is not an integer or out of range"));
    BOOST_CHECK(run({"XADD", "s", "+", "f", "v"}) ==
                error("ERR Invalid stream ID specified as stream command argument"));
    // strtoull's leading space, as Redis's string2ull falls back to it.
    BOOST_CHECK(run({"XADD", "s", " 9-1", "f", "v"}) == redis_reply::bulk("9-1"));
    BOOST_CHECK(run({"XTRIM", "s", "LIMIT", "5"}) ==
                error("ERR syntax error, LIMIT cannot be used without specifying a trimming "
                      "strategy"));
    BOOST_CHECK(run({"XTRIM", "s", "MAXLEN", "1", "LIMIT", "5"}) ==
                error("ERR syntax error, LIMIT cannot be used without the special ~ option"));
    BOOST_CHECK(run({"XTRIM", "s", "FOO", "1"}) == error("ERR syntax error"));

    // A string key answers WRONGTYPE for every stream command.
    (void)sm.apply(encode_redis_kv_command(redis_kv_set_command{"str", {std::byte{'x'}}, 0}),
                   ++index);
    const auto wrongtype = error(std::string(k_redis_wrongtype));
    BOOST_CHECK(run({"XADD", "str", "*", "f", "v"}) == wrongtype);
    BOOST_CHECK(read({"XLEN", "str"}) == wrongtype);
    BOOST_CHECK(read({"XRANGE", "str", "-", "+"}) == wrongtype);
}

BOOST_FIXTURE_TEST_CASE(ranges_read_in_id_order, fixture) {
    (void)run({"XADD", "s", "5-5", "f", "v"});
    (void)run({"XADD", "s", "5-6", "f", "v"});
    (void)run({"XADD", "s", "6-0", "a", "b"});
    BOOST_CHECK(read({"XRANGE", "s", "-", "+"}) ==
                redis_reply::array({entry("5-5", {"f", "v"}), entry("5-6", {"f", "v"}),
                                    entry("6-0", {"a", "b"})}));
    BOOST_CHECK(read({"XRANGE", "s", "(5-5", "+", "COUNT", "1"}) ==
                redis_reply::array({entry("5-6", {"f", "v"})}));
    BOOST_CHECK(read({"XREVRANGE", "s", "+", "-", "COUNT", "2"}) ==
                redis_reply::array({entry("6-0", {"a", "b"}), entry("5-6", {"f", "v"})}));
    BOOST_CHECK(read({"XRANGE", "s", "-", "+", "COUNT", "0"}) == redis_reply::null_array());
    // An incomplete end takes the last sequence.
    BOOST_CHECK(read({"XRANGE", "s", "5", "5"}) ==
                redis_reply::array({entry("5-5", {"f", "v"}), entry("5-6", {"f", "v"})}));
    BOOST_CHECK(read({"XRANGE", "s", "(18446744073709551615-18446744073709551615", "+"}) ==
                error("ERR invalid start ID for the interval"));
    BOOST_CHECK(read({"XRANGE", "s", "-", "+", "COUNT"}) == error("ERR syntax error"));
    BOOST_CHECK(read({"XRANGE", "none", "-", "+"}) == redis_reply::array({}));
    BOOST_CHECK(read({"XLEN", "none"}) == redis_reply::integer(0));
}

BOOST_FIXTURE_TEST_CASE(xdel_and_xsetid_keep_redis_metadata, fixture) {
    (void)run({"XADD", "s", "5-5", "f", "v"});
    (void)run({"XADD", "s", "5-6", "f", "v"});
    (void)run({"XADD", "s", "6-0", "a", "b"});
    BOOST_CHECK(run({"XDEL", "s", "5-5", "9-9"}) == redis_reply::integer(1));
    const auto& m = stream("s").meta();
    BOOST_CHECK(m._max_deleted_id == (redis_stream_id{5, 5}));
    BOOST_CHECK(m._first_id == (redis_stream_id{5, 6}));
    BOOST_CHECK_EQUAL(m._entries_added, 3U);
    BOOST_CHECK(run({"XSETID", "s", "1-1"}) ==
                error("ERR The ID specified in XSETID is smaller than current "
                      "max_deleted_entry_id"));
    BOOST_CHECK(run({"XSETID", "s", "7-0", "ENTRIESADDED", "1"}) ==
                error("ERR The entries_added specified in XSETID is smaller than the target "
                      "stream length"));
    BOOST_CHECK(run({"XSETID", "s", "7-0", "MAXDELETEDID", "8-0"}) ==
                error("ERR The ID specified in XSETID is smaller than the provided "
                      "max_deleted_entry_id"));
    BOOST_CHECK(run({"XSETID", "nope", "7-0"}) == error("ERR no such key"));
    BOOST_CHECK(run({"XSETID", "s", "7-0", "ENTRIESADDED", "5", "MAXDELETEDID", "5-5"}) ==
                redis_reply::simple("OK"));
    BOOST_CHECK(stream("s").meta()._last_id == (redis_stream_id{7, 0}));
    BOOST_CHECK_EQUAL(stream("s").meta()._entries_added, 5U);
    // The next auto ID follows the ID XSETID set.
    BOOST_CHECK(run({"XADD", "s", "7-*", "f", "v"}) == redis_reply::bulk("7-1"));
    // Deleting every entry leaves an empty stream, still a key.
    BOOST_CHECK(run({"XDEL", "s", "5-6", "6-0", "7-1"}) == redis_reply::integer(3));
    BOOST_CHECK(read({"XLEN", "s"}) == redis_reply::integer(0));
    BOOST_CHECK(read({"TYPE", "s"}) == redis_reply::simple("stream"));
    BOOST_CHECK(stream("s").meta()._first_id == redis_stream_id{});
}

BOOST_FIXTURE_TEST_CASE(exact_trims_and_chunk_boundary_trims, fixture) {
    for (int i = 1; i <= 300; ++i) {
        (void)run({"XADD", "s", std::to_string(i) + "-1", "f", "v"});
    }
    BOOST_CHECK_EQUAL(stream("s").chunks().size(), 3U);
    // `~` removes whole chunks of 128 while at least 100 stay (D13).
    BOOST_CHECK(run({"XTRIM", "s", "MAXLEN", "~", "100"}) == redis_reply::integer(128));
    // Its LIMIT stops before a chunk it would cross.
    BOOST_CHECK(run({"XTRIM", "s", "MAXLEN", "~", "0", "LIMIT", "100"}) == redis_reply::integer(0));
    // Exact trims remove entries inside a chunk too.
    BOOST_CHECK(run({"XTRIM", "s", "MAXLEN", "=", "150"}) == redis_reply::integer(22));
    BOOST_CHECK(read({"XLEN", "s"}) == redis_reply::integer(150));
    BOOST_CHECK(stream("s").meta()._first_id == (redis_stream_id{151, 1}));
    BOOST_CHECK(run({"XTRIM", "s", "MINID", "200"}) == redis_reply::integer(49));
    BOOST_CHECK(run({"XTRIM", "s", "MINID", "~", "290"}) == redis_reply::integer(57));
    BOOST_CHECK(read({"XLEN", "s"}) == redis_reply::integer(44));
    // XADD trims after adding.
    BOOST_CHECK(run({"XADD", "s", "MAXLEN", "2", "*", "f", "v"}, 5000) ==
                redis_reply::bulk("5000-0"));
    BOOST_CHECK(read({"XRANGE", "s", "-", "+"}) ==
                redis_reply::array({entry("300-1", {"f", "v"}), entry("5000-0", {"f", "v"})}));
    BOOST_CHECK(run({"XTRIM", "none", "MAXLEN", "0"}) == redis_reply::integer(0));
    // Trimming to nothing keeps the key.
    BOOST_CHECK(run({"XTRIM", "s", "MAXLEN", "0"}) == redis_reply::integer(2));
    BOOST_CHECK(read({"TYPE", "s"}) == redis_reply::simple("stream"));
}

BOOST_FIXTURE_TEST_CASE(chunks_depend_on_the_entries_not_the_history, fixture) {
    for (int i = 1; i <= 200; ++i) {
        (void)run({"XADD", "s", std::to_string(i) + "-0", "f", "v"});
    }
    (void)run({"XDEL", "s", "3-0", "150-0"});
    // A snapshot, KYTHIRA.INSTALL and the live stream hold the same chunks,
    // so a later `~` trim removes the same entries on each.
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    const auto& live = stream("s");
    const auto& restored = *copy.lookup("s")->_stream;
    BOOST_REQUIRE_EQUAL(restored.chunks().size(), live.chunks().size());
    for (std::size_t c = 0; c < live.chunks().size(); ++c) {
        BOOST_CHECK(*restored.chunks()[c] == *live.chunks()[c]);
    }
    BOOST_CHECK(restored.meta() == live.meta());
    BOOST_CHECK_EQUAL(restored.bytes(), live.bytes());

    const auto args = make_redis_install_args("s", *sm.lookup("s"));
    auto installed = redis_install_detail::make_entry<redis_kv_value_entry>(
        args[1], 0, args.begin() + 3, args.end());
    BOOST_REQUIRE(installed);
    BOOST_CHECK(installed->_stream->meta() == live.meta());
    BOOST_CHECK_EQUAL(installed->_stream->chunks().size(), live.chunks().size());

    // An empty stream survives a snapshot.
    (void)run({"XTRIM", "s", "MAXLEN", "0"});
    sm_type empty;
    empty.restore_from_snapshot(sm.get_state(), index);
    BOOST_REQUIRE(empty.lookup("s") != nullptr);
    BOOST_CHECK(empty.lookup("s")->_stream->empty());
    BOOST_CHECK(empty.lookup("s")->_stream->meta() == stream("s").meta());
}

BOOST_FIXTURE_TEST_CASE(limits_refuse_the_entry_past_them, fixture) {
    max_count = 2;
    BOOST_CHECK(run({"XADD", "s", "*", "f", "v"}) == redis_reply::bulk("1000-0"));
    BOOST_CHECK(run({"XADD", "s", "*", "f", "v"}) == redis_reply::bulk("1000-1"));
    BOOST_CHECK(run({"XADD", "s", "*", "f", "v"}) ==
                error("ERR collection exceeds the configured maximum of 2 elements"));
    BOOST_CHECK(read({"XLEN", "s"}) == redis_reply::integer(2));
    // The limit holds for the stream left after the trim, so a capped
    // stream at its limit keeps taking entries.
    BOOST_CHECK(run({"XADD", "s", "MAXLEN", "2", "*", "f", "v"}) == redis_reply::bulk("1000-2"));
    BOOST_CHECK(read({"XLEN", "s"}) == redis_reply::integer(2));
}

BOOST_AUTO_TEST_CASE(stream_records_wait_for_level_9) {
    fixture f(k_redis_zset_level);
    const auto id = static_cast<std::uint16_t>(redis_command_id::xadd);
    redis_kv_exec_command c;
    c._key = "s";
    c._command_id = id;
    c._now_ms = 1;
    c._mutable_keys = {std::byte{0}};
    c._args = {"s", "1000", "10", "0", "*", "none", "0", "=", "f", "v"};
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    BOOST_CHECK(f.sm.lookup("s") == nullptr);
}

// XINFO's checks before the key (subcommand, arity, HELP) and its answers
// on a stream, RESP2-flat where Redis's map is; every text from Redis 7.4.
BOOST_AUTO_TEST_CASE(xinfo_answers_as_redis_does) {
    fixture f;
    BOOST_TEST((f.run({"XADD", "s", "1-1", "a", "1"}) == redis_reply::bulk("1-1")));
    BOOST_TEST((f.run({"XADD", "s", "2-1", "b", "2", "c", "3"}) == redis_reply::bulk("2-1")));
    BOOST_TEST((f.run({"XDEL", "s", "1-1"}) == redis_reply::integer(1)));
    const auto pre = [](std::vector<std::string> a) {
        return redis_stream_detail::xinfo_precheck(a);
    };
    BOOST_TEST(!pre({"XINFO", "STREAM", "s"}).has_value());
    BOOST_TEST(!pre({"XINFO", "groups", "s"}).has_value());
    BOOST_TEST(
        (*pre({"XINFO", "NOPE", "s"}) == error("ERR unknown subcommand 'NOPE'. Try XINFO HELP.")));
    BOOST_TEST((*pre({"XINFO", "STREAM"}) ==
                error("ERR wrong number of arguments for 'xinfo|stream' command")));
    BOOST_TEST((*pre({"XINFO", "help", "x"}) ==
                error("ERR wrong number of arguments for 'xinfo|help' command")));
    BOOST_TEST(pre({"XINFO", "HELP"})->_elements.size() == 9U);

    const auto info = [&](std::vector<std::string> args) {
        return f.sm.evaluate_read(redis_command_id::xinfo, args[1], args, 1000);
    };
    const auto entry = [](std::string id, std::vector<std::string> fields) {
        std::vector<redis_reply> fs;
        for (auto& x : fields) {
            fs.push_back(redis_reply::bulk(std::move(x)));
        }
        return redis_reply::array({redis_reply::bulk(std::move(id)), redis_reply::array(fs)});
    };
    const auto head = [](std::int64_t len) {
        return std::vector<redis_reply>{redis_reply::bulk("length"),
                                        redis_reply::integer(len),
                                        redis_reply::bulk("radix-tree-keys"),
                                        redis_reply::integer(1),
                                        redis_reply::bulk("radix-tree-nodes"),
                                        redis_reply::integer(2),
                                        redis_reply::bulk("last-generated-id"),
                                        redis_reply::bulk("2-1"),
                                        redis_reply::bulk("max-deleted-entry-id"),
                                        redis_reply::bulk("1-1"),
                                        redis_reply::bulk("entries-added"),
                                        redis_reply::integer(2),
                                        redis_reply::bulk("recorded-first-entry-id"),
                                        redis_reply::bulk("2-1")};
    };
    auto basic = head(1);
    for (const auto& r : {redis_reply::bulk("groups"), redis_reply::integer(0),
                          redis_reply::bulk("first-entry"), entry("2-1", {"b", "2", "c", "3"}),
                          redis_reply::bulk("last-entry"), entry("2-1", {"b", "2", "c", "3"})}) {
        basic.push_back(r);
    }
    BOOST_TEST((info({"STREAM", "s"}) == redis_reply::map(basic)));
    auto full = head(1);
    for (const auto& r :
         {redis_reply::bulk("entries"), redis_reply::array({entry("2-1", {"b", "2", "c", "3"})}),
          redis_reply::bulk("groups"), redis_reply::array({})}) {
        full.push_back(r);
    }
    BOOST_TEST((info({"STREAM", "s", "FULL"}) == redis_reply::map(full)));
    BOOST_TEST((info({"STREAM", "s", "full", "count", "-1"}) == redis_reply::map(full)));
    BOOST_TEST((info({"STREAM", "s", "FULL", "COUNT", "x"}) ==
                error("ERR value is not an integer or out of range")));
    BOOST_TEST((info({"STREAM", "s", "COUNT", "1"}) ==
                error("ERR unknown subcommand or wrong number of arguments for 'STREAM'. Try "
                      "XINFO HELP.")));
    BOOST_TEST((info({"STREAM", "none"}) == error("ERR no such key")));
    BOOST_TEST((info({"GROUPS", "s"}) == redis_reply::array({})));
    BOOST_TEST((info({"CONSUMERS", "s", "g"}) ==
                error("NOGROUP No such consumer group 'g' for key name 's'")));
}

// XREAD's argument errors in Redis's order, and its IDs.
BOOST_AUTO_TEST_CASE(xread_parses_as_redis_does) {
    using namespace redis_stream_detail;
    const auto parse = [](std::vector<std::string> a) { return parse_xread(a); };
    const auto err = [&](std::vector<std::string> a) {
        auto p = parse(std::move(a));
        return std::holds_alternative<redis_reply>(p) ? std::get<redis_reply>(p)._text
                                                      : std::string("(parsed)");
    };
    auto ok = parse({"XREAD", "count", "-5", "BLOCK", "0", "STREAMS", "a", "b", "$", "1"});
    BOOST_REQUIRE(std::holds_alternative<xread_query>(ok));
    const auto& q = std::get<xread_query>(ok);
    BOOST_TEST(q._count == 0);
    BOOST_TEST(q._block.value_or(-1) == 0);
    BOOST_TEST((q._keys == std::vector<std::string>{"a", "b"}));
    BOOST_TEST((q._ids == std::vector<std::string>{"$", "1"}));
    BOOST_TEST(err({"XREAD", "STREAMS", "a", "b", "0"}) ==
               "ERR Unbalanced 'xread' list of streams: for each stream key an ID or '$' must be "
               "specified.");
    BOOST_TEST(err({"XREAD", "COUNT", "x", "STREAMS", "a", "0"}) ==
               "ERR value is not an integer or out of range");
    BOOST_TEST(err({"XREAD", "BLOCK", "-1", "STREAMS", "a", "0"}) == "ERR timeout is negative");
    BOOST_TEST(err({"XREAD", "BLOCK", "1.5", "STREAMS", "a", "0"}) ==
               "ERR timeout is not an integer or out of range");
    BOOST_TEST(err({"XREAD", "GROUP", "g", "c", "STREAMS", "a", "0"}) ==
               "ERR The GROUP option is only supported by XREADGROUP. You called XREAD instead.");
    BOOST_TEST(err({"XREAD", "NOACK", "STREAMS", "a", "0"}) ==
               "ERR The NOACK option is only supported by XREADGROUP. You called XREAD instead.");
    BOOST_TEST(err({"XREAD", "FOO", "STREAMS", "a", "0"}) == "ERR syntax error");
    BOOST_TEST(err({"XREAD", "COUNT", "1", "a", "0"}) == "ERR syntax error");
    BOOST_TEST(std::get<redis_reply>(parse_xread_id(">"))._text ==
               "ERR The > ID can be specified only when calling XREADGROUP using the GROUP "
               "<group> <consumer> option.");
    BOOST_TEST(std::get<redis_reply>(parse_xread_id("x"))._text == k_invalid_id);
    BOOST_TEST(std::get<redis_reply>(parse_xread_id("-"))._text == k_invalid_id);
    BOOST_TEST(std::get<redis_stream_id>(parse_xread_id("5")).text() == "5-0");
}
