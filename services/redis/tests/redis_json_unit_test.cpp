// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_json_unit_test.cpp
/// @brief JSON documents (.kiro/specs/redis-general-data-types/ task 49,
///        Requirement 48.1): golden/redis/json_vectors.txt (Redis 8's own
///        answers to seeded streams of JSON.SET, JSON.GET, JSON.DEL,
///        JSON.FORGET, JSON.TYPE, JSON.MGET and JSON.MSET calls, in RESP2
///        and RESP3, with a JSON.GET of every key after each write)
///        replayed the way a front end runs them, then the exec records'
///        own rules (immutable values, the byte limit, deadlines, the
///        level-16 gate), snapshots, KYTHIRA.INSTALL and the binary form.

#define BOOST_TEST_MODULE redis_json_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_acl.hpp>
#include <kythira/redis/redis_dump_restore.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_install_exec.hpp>
#include <kythira/redis/redis_json.hpp>
#include <kythira/redis/redis_json_exec.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>
#include <kythira/redis/redis_notify.hpp>

#include <algorithm>
#include <cstdint>
#include <fstream>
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
using sm_type = redis_kv_state_machine<std::uint64_t>;

constexpr std::uint64_t k_max_bytes = 64U * 1024U * 1024U;

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;

    explicit fixture(std::uint16_t level = k_redis_json_level) {
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", 3}), ++index);
        (void)sm.apply(encode_redis_kv_command(redis_kv_format_gate_command{"", level}), ++index);
    }

    auto exec(redis_command_id id, std::vector<std::string> args, std::uint8_t policy = 0,
              std::vector<std::byte> mutable_keys = {}, std::uint64_t now = 1000) -> redis_reply {
        const auto keys = redis_exec_keys(id, args);
        redis_kv_exec_command c;
        c._key = keys.empty() ? "" : keys.front();
        c._command_id = static_cast<std::uint16_t>(id);
        c._now_ms = now;
        c._policy = policy;
        c._mutable_keys = std::move(mutable_keys);
        c._args = std::move(args);
        return decode_redis_reply(sm.apply(encode_redis_kv_command(c), ++index));
    }

    /// One call as the front end runs it, in RESP `version`'s shape.
    auto run(const std::vector<std::string>& argv, int version = 2,
             std::uint64_t max_bytes = k_max_bytes) -> redis_reply {
        using namespace redis_json_detail;
        const auto name = upper_word(argv[0]);
        if (name == "SET") {
            return exec(redis_command_id::set, {argv[1], argv[2]});
        }
        if (name == "DEL") {
            return exec(redis_command_id::del, {argv[1]});
        }
        const auto* info = find_redis_command(name);
        BOOST_REQUIRE(info != nullptr);
        const auto id = static_cast<redis_command_id>(info->id);
        if (is_json_write(id)) {
            auto built = write_args(id, argv, max_bytes);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return *refusal;
            }
            auto args = std::get<std::vector<std::string>>(std::move(built));
            number_path_for(id, args, version);
            return shaped(id, exec(id, std::move(args)), version);
        }
        if (auto refusal = read_precheck(id, argv, version)) {
            return *refusal;
        }
        if (id == redis_command_id::json_mget) {
            std::vector<redis_reply> out;
            const std::vector<std::string> path{argv.back()};
            for (const auto key : read_keys(id, argv)) {
                out.push_back(sm.evaluate_read(id, std::string(key), path, 1000));
            }
            return redis_reply::array(std::move(out));
        }
        if (id == redis_command_id::json_debug) {
            // MEMORY (the front end answers HELP).
            const std::vector<std::string> args(argv.begin() + 3, argv.end());
            return sm.evaluate_read(id, argv[2], args, 1000);
        }
        const std::vector<std::string> args(argv.begin() + 2, argv.end());
        return shaped(id, sm.evaluate_read(id, argv[1], args, 1000), version);
    }

    auto text(const std::string& key) -> std::string {
        const auto r = sm.evaluate_read(redis_command_id::json_get, key, {}, 1000);
        return r._kind == redis_reply_kind::bulk ? r._text : std::string("(nil)");
    }
};

auto unhex(std::string_view h) -> std::string {
    std::string out;
    if (h == "-") {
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

/// A bulk reply's JSON object members, sorted: the module orders a
/// several-path JSON.GET's members by hash, Kythira by argument.
auto members_of(const std::string& reply) -> std::optional<std::vector<std::string>> {
    if (!reply.starts_with('$')) {
        return std::nullopt;
    }
    const auto start = reply.find("\r\n");
    if (start == std::string::npos || reply.size() < start + 4) {
        return std::nullopt;
    }
    const auto body = reply.substr(start + 2, reply.size() - start - 4);
    auto parsed = redis_json::parse(body);
    if (parsed._error || parsed._value->_kind != redis_json::kind::object) {
        return std::nullopt;
    }
    std::vector<std::string> out;
    for (const auto& [k, v] : parsed._value->_object) {
        out.push_back(k + "=" + redis_json::to_text(*v));
    }
    std::sort(out.begin(), out.end());
    return out;
}

/// Whether two several-path replies hold the same members in another
/// order. With INDENT, NEWLINE or SPACE the text is no longer JSON, so
/// there the same bytes in another order must do.
auto same_members(const std::string& got, const std::string& want) -> bool {
    const auto a = members_of(got);
    const auto b = members_of(want);
    if (a || b) {
        return a == b;
    }
    auto x = got;
    auto y = want;
    std::sort(x.begin(), x.end());
    std::sort(y.begin(), y.end());
    return x == y;
}

}  // namespace

namespace {

/// Replays a golden file of Redis 8's answers (tools/generate_json_vectors.py).
auto replay(const std::string& name, std::size_t at_least) -> void {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/" + name);
    BOOST_REQUIRE(in);
    std::optional<fixture> f;
    int version = 2;
    bool unordered = false;
    std::string line;
    std::vector<std::string> argv;
    std::size_t cases = 0;
    std::size_t mismatches = 0;
    std::size_t streams = 0;
    while (std::getline(in, line)) {
        if (line.starts_with("V ")) {
            // Each stream starts on an empty server.
            version = std::stoi(line.substr(2));
            f.emplace();
            ++streams;
        } else if (line == "U") {
            unordered = true;
        } else if (line.starts_with("C ")) {
            argv.clear();
            std::istringstream words(line.substr(2));
            std::string w;
            while (words >> w) {
                argv.push_back(unhex(w));
            }
        } else if (line.starts_with("R ")) {
            BOOST_REQUIRE(f);
            const auto want = unhex(line.substr(2));
            const auto got = render_redis_reply(f->run(argv, version), version);
            ++cases;
            const bool same = got == want || (unordered && same_members(got, want));
            unordered = false;
            if (!same && ++mismatches <= 20) {
                std::string call;
                for (const auto& a : argv) {
                    call += printable(a) + " ";
                }
                BOOST_ERROR("RESP" << version << " case " << cases << ": " << call << "-> "
                                   << printable(got) << " want " << printable(want));
            }
        }
    }
    BOOST_CHECK_EQUAL(mismatches, 0U);
    BOOST_CHECK_EQUAL(streams, 4U);
    BOOST_CHECK_GT(cases, at_least);
}

}  // namespace

BOOST_AUTO_TEST_CASE(answers_match_redis_8) {
    replay("json_vectors.txt", 8000);
}

/// The part 2 commands: NUMINCRBY through RESP, and FORMAT EXPAND.
BOOST_AUTO_TEST_CASE(the_other_commands_answer_as_redis_8) {
    replay("json_ops_vectors.txt", 8000);
}

BOOST_FIXTURE_TEST_CASE(writes_keep_the_deadline_and_an_empty_root_deletes, fixture) {
    BOOST_CHECK(run({"JSON.SET", "k", "$", R"({"a":[1,2],"b":{}})"}) == redis_reply::simple("OK"));
    BOOST_CHECK(exec(redis_command_id::pexpireat, {"k", "9000"}) == redis_reply::integer(1));
    BOOST_CHECK(run({"JSON.SET", "k", "$.a[0]", "7"}) == redis_reply::simple("OK"));
    BOOST_CHECK(run({"JSON.SET", "k", "$.c", R"("x")"}) == redis_reply::simple("OK"));
    BOOST_CHECK_EQUAL(text("k"), R"({"a":[7,2],"b":{},"c":"x"})");
    BOOST_CHECK(sm.evaluate_read(redis_command_id::pttl, "k", {}, 1000) ==
                redis_reply::integer(8000));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::type, "k", {}, 1000) ==
                redis_reply::simple("ReJSON-RL"));
    const std::vector<std::string> encoding{"ENCODING", "k"};
    BOOST_CHECK(sm.evaluate_read(redis_command_id::object, "k", encoding, 1000) ==
                redis_reply::bulk("raw"));
    // Deleting the last members leaves an empty root, which deletes the
    // key, as the module does.
    BOOST_CHECK(run({"JSON.DEL", "k", "$.*"}) == redis_reply::integer(3));
    BOOST_CHECK(sm.lookup("k") == nullptr);
    // An expired document is no key.
    BOOST_CHECK(run({"JSON.SET", "e", "$", "1"}) == redis_reply::simple("OK"));
    BOOST_CHECK(exec(redis_command_id::pexpireat, {"e", "1500"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::json_set, {"e", "100", "$.a", "1", "-"}, 0, {}, 2000) ==
                redis_reply::error("ERR new objects must be created at the root"));
}

BOOST_FIXTURE_TEST_CASE(wrong_types_answer_as_the_module_does, fixture) {
    BOOST_CHECK(run({"SET", "s", "v"}) == redis_reply::simple("OK"));
    const auto wrong = redis_reply::error("Existing key has wrong Redis type");
    BOOST_CHECK(run({"JSON.SET", "s", "$", "1"}) == wrong);
    BOOST_CHECK(run({"JSON.GET", "s"}) == wrong);
    BOOST_CHECK(run({"JSON.TYPE", "s"}) == wrong);
    BOOST_CHECK(run({"JSON.DEL", "s"}) == wrong);
    BOOST_CHECK(run({"JSON.MSET", "n", "$", "1", "s", "$", "2"}) == wrong);
    BOOST_CHECK(sm.lookup("n") == nullptr);
    // JSON.MGET answers null for a key of another type.
    BOOST_CHECK(run({"JSON.SET", "j", "$", "[1]"}) == redis_reply::simple("OK"));
    BOOST_CHECK(run({"JSON.MGET", "s", "j", "$"}) ==
                redis_reply::array({redis_reply::null(), redis_reply::bulk("[[1]]")}));
    // A string command on a document is WRONGTYPE.
    BOOST_CHECK(sm.evaluate_read(redis_command_id::get, "j", {}, 1000).is_error());
    // RESP3 wraps JSON.TYPE's answer once more.
    BOOST_CHECK(run({"JSON.TYPE", "j"}, 3) == redis_reply::array({redis_reply::bulk("array")}));
}

// Outside the user's mutable prefixes (D11) a document may be created but
// not changed.
BOOST_FIXTURE_TEST_CASE(the_immutable_rule, fixture) {
    const auto rule = redis_kv_exec_policy::immutable_rule;
    const auto conflict = redis_reply::error("ERR value conflict for an existing key");
    const auto set = [&](std::string key, std::string path, std::string value,
                         std::vector<std::byte> bits = {}) {
        return exec(redis_command_id::json_set,
                    {std::move(key), "100000", std::move(path), std::move(value), "-"}, rule,
                    std::move(bits));
    };
    BOOST_CHECK(set("k", "$", R"({"a":1})") == redis_reply::simple("OK"));
    BOOST_CHECK(set("k", "$.a", "2") == conflict);
    BOOST_CHECK(exec(redis_command_id::json_del, {"k", "$.a"}, rule) == conflict);
    // A write that changes nothing passes.
    BOOST_CHECK(exec(redis_command_id::json_del, {"k", "$.zz"}, rule) == redis_reply::integer(0));
    BOOST_CHECK(set("k", "$.a", "2", {std::byte{1}}) == redis_reply::simple("OK"));
    BOOST_CHECK_EQUAL(text("k"), R"({"a":2})");
    // JSON.MSET: one bit per key in record order; any refusal refuses all.
    BOOST_CHECK(exec(redis_command_id::json_mset, {"100000", "n", "$", "1", "k", "$.a", "3"},
                     rule) == conflict);
    BOOST_CHECK(sm.lookup("n") == nullptr);
    BOOST_CHECK(exec(redis_command_id::json_mset, {"100000", "n", "$", "1", "k", "$.a", "3"}, rule,
                     {std::byte{2}}) == redis_reply::simple("OK"));
    BOOST_CHECK_EQUAL(text("k"), R"({"a":3})");
    BOOST_CHECK_EQUAL(text("n"), "1");
}

BOOST_FIXTURE_TEST_CASE(the_byte_limit_refuses_the_document_past_it, fixture) {
    BOOST_CHECK(run({"JSON.SET", "k", "$", "[1,2]"}, 2, 1000) == redis_reply::simple("OK"));
    const std::string big = "\"" + std::string(2000, 'x') + "\"";
    BOOST_CHECK(run({"JSON.SET", "k", "$[0]", big}, 2, 1000) ==
                redis_reply::error("ERR collection exceeds the configured maximum of 1000 bytes"));
    BOOST_CHECK(run({"JSON.MSET", "n", "$", "1", "k", "$[1]", big}, 2, 1000) ==
                redis_reply::error("ERR collection exceeds the configured maximum of 1000 bytes"));
    BOOST_CHECK_EQUAL(text("k"), "[1,2]");
    BOOST_CHECK(sm.lookup("n") == nullptr);
}

BOOST_FIXTURE_TEST_CASE(documents_survive_snapshots_and_install, fixture) {
    const std::string doc =
        R"({"a":[1,-2,18446744073709551615,2.5,-0.0,1e300],"b":{"c":null,"d":true,"e":false},"s":"\u00e9\n"})";
    BOOST_CHECK(run({"JSON.SET", "k", "$", doc}) == redis_reply::simple("OK"));
    const auto want = text("k");
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    BOOST_REQUIRE(copy.lookup("k") != nullptr);
    BOOST_CHECK_EQUAL(redis_json::to_text(*copy.lookup("k")->_json), want);
    BOOST_CHECK(redis_entry_type(*copy.lookup("k")) == redis_value_type::json);

    const auto args = make_redis_install_args("k", *sm.lookup("k"));
    BOOST_CHECK_EQUAL(args[1], "json");
    auto installed = redis_install_detail::make_entry<redis_kv_value_entry>(
        args[1], 0, args.begin() + 3, args.end());
    BOOST_REQUIRE(installed);
    BOOST_CHECK_EQUAL(redis_json::to_text(*installed->_json), want);
}

BOOST_AUTO_TEST_CASE(the_binary_form_reads_back_and_refuses_damage) {
    const auto parsed = redis_json::parse(R"([{"k":[1,2.5,"s",null,true]},-7,{}])");
    BOOST_REQUIRE(!parsed._error);
    const auto bytes = redis_json::encode(*parsed._value);
    const auto back = redis_json::decode(bytes);
    BOOST_REQUIRE(back);
    BOOST_CHECK_EQUAL(redis_json::to_text(*back), redis_json::to_text(*parsed._value));
    BOOST_CHECK_EQUAL(redis_json::bytes_of(*back), redis_json::bytes_of(*parsed._value));
    // Every cut and a trailing byte are refused.
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        BOOST_CHECK(!redis_json::decode(std::string_view(bytes).substr(0, n)));
    }
    BOOST_CHECK(!redis_json::decode(bytes + "x"));
}

// Below level 16 a replica does not know the JSON records: each is
// refused before the gate.
BOOST_AUTO_TEST_CASE(json_records_wait_for_level_16) {
    fixture f(k_redis_database_level);
    redis_kv_exec_command c;
    c._key = "k";
    c._command_id = static_cast<std::uint16_t>(redis_command_id::json_set);
    c._now_ms = 1;
    c._args = {"k", "100", "$", "1", "-"};
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    BOOST_CHECK(f.sm.lookup("k") == nullptr);
    BOOST_CHECK(
        redis_command_needs_json_level(static_cast<std::uint16_t>(redis_command_id::json_mset)));
    BOOST_CHECK(
        !redis_command_needs_json_level(static_cast<std::uint16_t>(redis_command_id::swapdb)));
}

// Every JSON command's key spec is `RW ACCESS UPDATE`, so each needs read
// and write access to its keys, as Redis 8's ACL has it.
BOOST_AUTO_TEST_CASE(json_commands_need_read_and_write_access) {
    const auto both = redis_key_access::read | redis_key_access::write;
    for (const auto* name : {"JSON.GET", "JSON.TYPE", "JSON.MGET", "JSON.SET", "JSON.MSET",
                             "JSON.DEL", "JSON.FORGET", "JSON.NUMINCRBY", "JSON.ARRPOP",
                             "JSON.MERGE", "JSON.RESP", "JSON.DEBUG", "JSON.OBJKEYS"}) {
        BOOST_CHECK_EQUAL(redis_command_key_access(name), both);
    }
    const auto* info = find_redis_command("JSON.GET");
    BOOST_REQUIRE(info != nullptr);
    BOOST_CHECK((info->acl_categories & redis_acl_category::json) != 0U);
    BOOST_CHECK(parse_redis_acl_category("json") == redis_acl_category::json);
}

BOOST_AUTO_TEST_CASE(json_mset_names_every_third_word_a_key) {
    const std::vector<std::string> args{"100", "a", "$", "1", "b", "$", "2"};
    BOOST_CHECK(redis_exec_key_positions(redis_command_id::json_mset, args) ==
                (std::vector<std::size_t>{1, 4}));
    BOOST_CHECK(redis_json_detail::get_without_format(
                    {"JSON.GET", "k", "FORMAT", "STRING", "INDENT", "FORMAT", "$"}) ==
                (std::vector<std::string>{"JSON.GET", "k", "INDENT", "FORMAT", "$"}));
}

// A write that fails part of the way keeps what it changed before the
// failure, as the module does; a write that would grow a document past the
// limit changes nothing, and one that shrinks it is let through.
BOOST_FIXTURE_TEST_CASE(partial_writes_stay_and_the_limit_holds, fixture) {
    BOOST_CHECK(run({"JSON.SET", "k", "$", R"({"b":2,"a":1e308,"l":[1,2,3]})"}) ==
                redis_reply::simple("OK"));
    BOOST_CHECK(run({"JSON.NUMMULTBY", "k", "$.*", "10"}) ==
                redis_reply::error("result is not a number"));
    BOOST_CHECK_EQUAL(text("k"), R"({"b":20,"a":1e308,"l":[1,2,3]})");
    const auto small = redis_json::bytes_of(*sm.lookup("k")->_json);
    BOOST_CHECK(run({"JSON.ARRAPPEND", "k", "$.l", "4"}, 2, small).is_error());
    BOOST_CHECK_EQUAL(text("k"), R"({"b":20,"a":1e308,"l":[1,2,3]})");
    BOOST_CHECK(run({"JSON.ARRPOP", "k", "$.l"}, 2, small / 2) ==
                redis_reply::array({redis_reply::bulk("3")}));
    // RESP3 answers a legacy path's number as the JSONPath's array.
    BOOST_CHECK(run({"JSON.NUMINCRBY", "k", ".b", "0.5"}, 3) ==
                redis_reply::array({redis_reply::double_value("20.5")}));
    BOOST_CHECK(run({"JSON.NUMINCRBY", "k", ".b", "1"}, 2) == redis_reply::bulk("21.5"));
    BOOST_CHECK(run({"JSON.DEBUG", "MEMORY", "k", "$.l"})._kind == redis_reply_kind::array);
}

// Each JSON write that changed something raises `json.<command>` in the
// module class (d); JSON.FORGET raises json.del.
BOOST_AUTO_TEST_CASE(json_writes_raise_module_events) {
    const auto names = [](redis_command_id id, std::vector<std::string> args,
                          const redis_reply& reply) {
        std::vector<std::string> out;
        for (const auto& e : redis_notify::events_of(id, args, 0, reply)) {
            BOOST_CHECK_EQUAL(e._class, redis_notify::module);
            out.push_back(e._name + " " + e._key);
        }
        return out;
    };
    using v = std::vector<std::string>;
    BOOST_CHECK(names(redis_command_id::json_numincrby, {"k", "9", "$.a", "1"},
                      redis_reply::bulk("[null,3]")) == v{"json.numincrby k"});
    BOOST_CHECK(
        names(redis_command_id::json_numincrby, {"k", "9", "$.a", "1"}, redis_reply::bulk("[null]"))
            .empty());
    BOOST_CHECK(names(redis_command_id::json_forget, {"k"}, redis_reply::integer(1)) ==
                v{"json.del k"});
    BOOST_CHECK(names(redis_command_id::json_mset, {"9", "a", "$", "1", "b", "$", "2"},
                      redis_reply::simple("OK")) == (v{"json.mset a", "json.mset b"}));
    BOOST_CHECK(names(redis_command_id::json_arrpop, {"k", "9", "$.a"},
                      redis_reply::array({redis_reply::null()}))
                    .empty());
    BOOST_CHECK(names(redis_command_id::json_toggle, {"k", "9", ".b"}, redis_reply::bulk("true")) ==
                v{"json.toggle k"});
    BOOST_CHECK(names(redis_command_id::json_clear, {"k", "9"}, redis_reply::integer(0)).empty());
}

// Task 49c: DUMP writes a document as Redis 8 does (RDB 12, module type 7
// under `ReJSON-RL` encoding 3, one string field of JSON text), and
// RESTORE reads Redis 8's own dumps back. The payloads are Redis 8.0.6's
// DUMP of each document.
BOOST_AUTO_TEST_CASE(dump_and_restore_match_redis_8) {
    const std::vector<std::pair<std::string, std::string>> cases{
        {"1", "078145e25238df912c0305c001000c00222cd49b19246847"},
        {R"("ab")", "078145e25238df912c03050422616222000c0097dbe8dea7348cd9"},
        {R"({"a":[1,2.5,"x",null,true,false],"b":{}})",
         "078145e25238df912c0305287b2261223a5b312c322e352c2278222c6e756c6c2c747275652c66616c73"
         "655d2c2262223a7b7d7d000c002dc739ee1df8606f"},
        {"18446744073709551615",
         "078145e25238df912c0305143138343436373434303733373039353531363135000c00ebf913ea69393bd"
         "3"},
        {"-0.0", "078145e25238df912c0305042d302e30000c00034531c68a772913"},
    };
    for (const auto& [text, hex] : cases) {
        const auto redis = unhex(hex);
        const auto value = rdb_value::make_json(text);
        BOOST_CHECK_EQUAL(printable(rdb_dump_value(value, rdb_dump_format_for(value))),
                          printable(redis));
        auto restored = redis_restore_payload(redis);
        BOOST_REQUIRE(std::holds_alternative<redis_restore_value>(restored));
        const auto& r = std::get<redis_restore_value>(restored);
        BOOST_CHECK_EQUAL(r._type, "json");
        BOOST_REQUIRE_EQUAL(r._elements.size(), 1U);
        const auto doc = redis_json::decode(r._elements.front());
        BOOST_REQUIRE(doc);
        BOOST_CHECK_EQUAL(redis_json::to_text(*doc), text);
    }
    // Another module's value, and text that is not JSON, are refused.
    auto other = rdb_dump_value(rdb_value::make_json("1"), {rdb_magic::redis, 12});
    other[2] = static_cast<char>(other[2] ^ 0x10);
    BOOST_CHECK(!std::holds_alternative<redis_restore_value>(redis_restore_payload(
        rdb_dump_wrap(7, other.substr(1, other.size() - 11), {rdb_magic::redis, 12}))));
    BOOST_CHECK(std::get<std::string>(redis_restore_payload(rdb_dump_value(
                                          rdb_value::make_json("{"), {rdb_magic::redis, 12})))
                    .starts_with("ERR Bad data format: EOF while parsing"));
}
