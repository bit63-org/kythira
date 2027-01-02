// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_bloom_unit_test.cpp
/// @brief Bloom filters (.kiro/specs/redis-general-data-types/ task 50,
///        Requirement 48.2): golden/redis/bloom_vectors.txt (Redis 8's own
///        answers to seeded streams of BF.* calls in RESP2 and RESP3, each
///        write followed by BF.DEBUG and BF.SCANDUMP of its key, with
///        filters copied between keys through SCANDUMP and LOADCHUNK)
///        replayed the way a front end runs them, then the exec records'
///        own rules (immutable values, the byte limit, deadlines, the
///        level-17 gate), snapshots, KYTHIRA.INSTALL, the binary form and
///        the pages versions share.

#define BOOST_TEST_MODULE redis_bloom_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_bloom.hpp>
#include <kythira/redis/redis_bloom_cmd.hpp>
#include <kythira/redis/redis_bloom_exec.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_install_exec.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>

#include <cstdint>
#include <fstream>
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
using sm_type = redis_kv_state_machine<std::uint64_t>;

constexpr std::uint64_t k_max_bytes = 64U * 1024U * 1024U;

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;

    explicit fixture(std::uint16_t level = k_redis_probabilistic_level) {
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
        using namespace redis_bloom_detail;
        const auto name = redis_bloom_cmd::upper(argv[0]);
        if (name == "SET") {
            return exec(redis_command_id::set, {argv[1], argv[2]});
        }
        if (name == "DEL") {
            return exec(redis_command_id::del, {argv[1]});
        }
        const auto* info = find_redis_command(name);
        BOOST_REQUIRE(info != nullptr);
        const auto id = static_cast<redis_command_id>(info->id);
        if (auto refusal = redis_bloom_cmd::precheck(id, argv)) {
            return *refusal;
        }
        if (is_bloom_write(id)) {
            auto built = write_args(id, argv, max_bytes);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return *refusal;
            }
            // The reply crosses the log as RESP2 would, and comes back in
            // the client's shape.
            auto reply = exec(id, std::get<std::vector<std::string>>(std::move(built)));
            auto tree = parse_resp2_reply(render_redis_reply(reply, 2));
            BOOST_REQUIRE(tree);
            if (version < 3) {
                return std::move(*tree);
            }
            return redis_bloom_cmd::from_resp2(id, argv, std::move(*tree));
        }
        const std::vector<std::string> args(argv.begin() + 2, argv.end());
        auto reply =
            redis_bloom_cmd::shaped(id, argv, sm.evaluate_read(id, argv[1], args, 1000), version);
        if (version >= 3) {
            return reply;
        }
        // RESP2's answer as a client reads it (booleans are integers).
        auto tree = parse_resp2_reply(render_redis_reply(reply, 2));
        BOOST_REQUIRE(tree);
        return std::move(*tree);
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
    for (const char c : s.substr(0, 400)) {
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

}  // namespace

BOOST_AUTO_TEST_CASE(answers_match_redis_8) {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/bloom_vectors.txt");
    BOOST_REQUIRE(in);
    std::optional<fixture> f;
    int version = 2;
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
            if (got != want && ++mismatches <= 20) {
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
    BOOST_CHECK_GT(cases, 8000U);
}

BOOST_FIXTURE_TEST_CASE(writes_keep_the_deadline_and_answer_the_module_type, fixture) {
    BOOST_CHECK(run({"BF.ADD", "k", "a"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::pexpireat, {"k", "9000"}) == redis_reply::integer(1));
    BOOST_CHECK(run({"BF.MADD", "k", "b", "a"}) ==
                redis_reply::array({redis_reply::integer(1), redis_reply::integer(0)}));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::pttl, "k", {}, 1000) ==
                redis_reply::integer(8000));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::type, "k", {}, 1000) ==
                redis_reply::simple("MBbloom--"));
    const std::vector<std::string> encoding{"ENCODING", "k"};
    BOOST_CHECK(sm.evaluate_read(redis_command_id::object, "k", encoding, 1000) ==
                redis_reply::bulk("raw"));
    // A string command on a filter is WRONGTYPE; BF.EXISTS on a string 0.
    BOOST_CHECK(sm.evaluate_read(redis_command_id::get, "k", {}, 1000).is_error());
    BOOST_CHECK(run({"SET", "s", "v"}) == redis_reply::simple("OK"));
    BOOST_CHECK(run({"BF.EXISTS", "s", "a"}) == redis_reply::integer(0));
    BOOST_CHECK(run({"BF.ADD", "s", "a"}).is_error());
    // RESP3 answers booleans, and BF.INFO a map.
    BOOST_CHECK(run({"BF.EXISTS", "k", "b"}, 3) == redis_reply::boolean(true));
    BOOST_CHECK(run({"BF.ADD", "k", "c"}, 3) == redis_reply::boolean(true));
    const auto info = run({"BF.INFO", "k", "ITEMS"}, 3);
    BOOST_CHECK(info == redis_reply::map({redis_reply::simple("Number of items inserted"),
                                          redis_reply::integer(3)}));
    BOOST_CHECK(run({"BF.INFO", "k", "ITEMS"}, 2) == redis_reply::array({redis_reply::integer(3)}));
    // An expired filter is no key.
    BOOST_CHECK(sm.evaluate_read(redis_command_id::bf_card, "k", {}, 9500) ==
                redis_reply::integer(0));
}

// Outside the user's mutable prefixes (D11) a filter may be created but
// not changed.
BOOST_FIXTURE_TEST_CASE(the_immutable_rule, fixture) {
    const auto rule = redis_kv_exec_policy::immutable_rule;
    const auto conflict = redis_reply::error("ERR value conflict for an existing key");
    const auto add = [&](std::string item, std::vector<std::byte> bits = {}) {
        return exec(redis_command_id::bf_add, {"k", "100000", std::move(item)}, rule,
                    std::move(bits));
    };
    // The record's reply is RESP3's (the front end renders it).
    BOOST_CHECK(add("a") == redis_reply::boolean(true));
    BOOST_CHECK(add("b") == conflict);
    // An add that changes nothing passes.
    BOOST_CHECK(add("a") == redis_reply::boolean(false));
    BOOST_CHECK(add("b", {std::byte{1}}) == redis_reply::boolean(true));
}

// A filter past the collection byte limit is refused before its bits are
// allocated, whether made, grown or loaded.
BOOST_FIXTURE_TEST_CASE(the_byte_limit_refuses_a_filter_past_it, fixture) {
    const auto limit = redis_reply::error(
        "ERR collection exceeds the configured maximum of "
        "1000 bytes");
    BOOST_CHECK(run({"BF.RESERVE", "big", "0.0001", "1000000000"}, 2, 1000) == limit);
    BOOST_CHECK(sm.lookup("big") == nullptr);
    BOOST_CHECK(run({"BF.INSERT", "big", "CAPACITY", "100000", "ITEMS", "a"}, 2, 1000) == limit);
    BOOST_CHECK(sm.lookup("big") == nullptr);
    // A chain that would grow past it refuses the item that needs a new
    // filter, and keeps the rest.
    BOOST_CHECK(run({"BF.RESERVE", "k", "0.01", "10", "EXPANSION", "1000"}, 2, 1000) ==
                redis_reply::simple("OK"));
    std::vector<std::string> madd{"BF.MADD", "k"};
    for (int i = 0; i < 40; ++i) {
        madd.push_back("i" + std::to_string(i));
    }
    const auto r = run(madd, 2, 1000);
    BOOST_REQUIRE(r._kind == redis_reply_kind::array);
    BOOST_CHECK(r._elements.back() == limit);
    BOOST_CHECK(run({"BF.INFO", "k", "FILTERS"}) == redis_reply::array({redis_reply::integer(1)}));
    // A header naming a huge filter is refused before it is allocated.
    redis_bloom::chain c = *redis_bloom::chain::make(1000000, 0.001, 2, false);
    BOOST_CHECK(run({"BF.LOADCHUNK", "l", "1", c.header()}, 2, 1000) == limit);
    BOOST_CHECK(sm.lookup("l") == nullptr);
}

BOOST_FIXTURE_TEST_CASE(filters_survive_snapshots_and_install, fixture) {
    BOOST_CHECK(run({"BF.RESERVE", "k", "0.01", "5", "EXPANSION", "3"}) ==
                redis_reply::simple("OK"));
    std::vector<std::string> madd{"BF.MADD", "k"};
    for (int i = 0; i < 60; ++i) {
        madd.push_back("i" + std::to_string(i));
    }
    (void)run(madd);
    const auto want = sm.lookup("k")->_bloom->encode();
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    BOOST_REQUIRE(copy.lookup("k") != nullptr);
    BOOST_CHECK(redis_entry_type(*copy.lookup("k")) == redis_value_type::bloom);
    BOOST_CHECK(copy.lookup("k")->_bloom->encode() == want);

    const auto args = make_redis_install_args("k", *sm.lookup("k"));
    BOOST_CHECK_EQUAL(args[1], "bloom");
    auto installed = redis_install_detail::make_entry<redis_kv_value_entry>(
        args[1], 0, args.begin() + 3, args.end());
    BOOST_REQUIRE(installed);
    BOOST_CHECK(installed->_bloom->encode() == want);
}

BOOST_AUTO_TEST_CASE(the_binary_form_reads_back_and_refuses_damage) {
    auto c = *redis_bloom::chain::make(3, 0.1, 2, false);
    for (int i = 0; i < 20; ++i) {
        (void)c.add("i" + std::to_string(i));
    }
    const auto bytes = c.encode();
    const auto back = redis_bloom::chain::decode(bytes);
    BOOST_REQUIRE(back);
    BOOST_CHECK(*back == c);
    BOOST_CHECK(back->contains("i7"));
    // Every cut and a trailing byte are refused.
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        BOOST_CHECK(!redis_bloom::chain::decode(std::string_view(bytes).substr(0, n)));
    }
    BOOST_CHECK(!redis_bloom::chain::decode(bytes + "x"));
}

// An add copies the pages its bits fall in; the rest stay shared with the
// version before it.
BOOST_AUTO_TEST_CASE(versions_share_the_pages_an_add_left_alone) {
    auto older = *redis_bloom::chain::make(100000, 0.01, 2, false);
    const auto total = older.bytes();
    auto newer = older;
    BOOST_CHECK(newer.add("x") == redis_bloom::chain::added::yes);
    const auto unshared = older.unshared_bytes(&newer);
    // One page per hash at most (8 for a 1 in 200 filter).
    BOOST_CHECK_LE(unshared, redis_bloom::k_chain_overhead + redis_bloom::k_link_overhead +
                                 (8U * redis_bloom::bitmap::k_page));
    BOOST_CHECK_GT(total, 100U * 1024U);
    BOOST_CHECK_EQUAL(older.unshared_bytes(nullptr), total);
    BOOST_CHECK(!older.contains("x"));
    BOOST_CHECK(newer.contains("x"));
}

// Below level 17 a replica does not know the probabilistic records: each
// is refused before the gate.
BOOST_AUTO_TEST_CASE(bloom_records_wait_for_level_17) {
    fixture f(k_redis_json_level);
    redis_kv_exec_command c;
    c._key = "k";
    c._command_id = static_cast<std::uint16_t>(redis_command_id::bf_add);
    c._now_ms = 1;
    c._args = {"k", "100", "a"};
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    BOOST_CHECK(f.sm.lookup("k") == nullptr);
    BOOST_CHECK(redis_command_needs_probabilistic_level(
        static_cast<std::uint16_t>(redis_command_id::tdigest_rank)));
    BOOST_CHECK(!redis_command_needs_probabilistic_level(
        static_cast<std::uint16_t>(redis_command_id::json_mset)));
}
