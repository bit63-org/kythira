// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_cuckoo_unit_test.cpp
/// @brief Cuckoo filters (.kiro/specs/redis-general-data-types/ task 50,
///        Requirement 48.2): golden/redis/cuckoo_vectors.txt (Redis 8's own
///        answers to seeded streams of CF.* calls in RESP2 and RESP3, each
///        write followed by CF.DEBUG and its filters' slots, with filters
///        kicked, grown, compacted, filled to the last filter and copied
///        between keys through SCANDUMP and LOADCHUNK) replayed the way a
///        front end runs them, then the exec records' own rules (immutable
///        values, the byte limit, deadlines, the level-17 gate), snapshots,
///        KYTHIRA.INSTALL, the binary form and the pages versions share.

#define BOOST_TEST_MODULE redis_cuckoo_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cuckoo.hpp>
#include <kythira/redis/redis_cuckoo_cmd.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_install_exec.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>
#include <kythira/redis/redis_probabilistic.hpp>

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
        if (auto refusal = redis_probabilistic::precheck(id, argv)) {
            return *refusal;
        }
        if (redis_probabilistic::is_write(id)) {
            auto built = redis_probabilistic::write_args(id, argv, max_bytes);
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
            return redis_probabilistic::from_resp2(id, argv, std::move(*tree));
        }
        const std::vector<std::string> args(argv.begin() + 2, argv.end());
        auto reply = redis_probabilistic::shaped(
            id, argv, sm.evaluate_read(id, argv[1], args, 1000), version);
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
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/cuckoo_vectors.txt");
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
    BOOST_CHECK_GT(cases, 10000U);
}

BOOST_FIXTURE_TEST_CASE(writes_keep_the_deadline_and_answer_the_module_type, fixture) {
    BOOST_CHECK(run({"CF.ADD", "k", "a"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::pexpireat, {"k", "9000"}) == redis_reply::integer(1));
    BOOST_CHECK(run({"CF.INSERTNX", "k", "ITEMS", "b", "a"}) ==
                redis_reply::array({redis_reply::integer(1), redis_reply::integer(0)}));
    BOOST_CHECK(run({"CF.DEL", "k", "b"}) == redis_reply::integer(1));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::pttl, "k", {}, 1000) ==
                redis_reply::integer(8000));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::type, "k", {}, 1000) ==
                redis_reply::simple("MBbloomCF"));
    const std::vector<std::string> encoding{"ENCODING", "k"};
    BOOST_CHECK(sm.evaluate_read(redis_command_id::object, "k", encoding, 1000) ==
                redis_reply::bulk("raw"));
    // A string command on a filter is WRONGTYPE; lookups on a string 0,
    // and CF.DEL "Not found".
    BOOST_CHECK(sm.evaluate_read(redis_command_id::get, "k", {}, 1000).is_error());
    BOOST_CHECK(run({"SET", "s", "v"}) == redis_reply::simple("OK"));
    BOOST_CHECK(run({"CF.EXISTS", "s", "a"}) == redis_reply::integer(0));
    BOOST_CHECK(run({"CF.COUNT", "s", "a"}) == redis_reply::integer(0));
    BOOST_CHECK(run({"CF.DEL", "s", "a"}) == redis_reply::error("Not found"));
    BOOST_CHECK(run({"CF.ADD", "s", "a"}).is_error());
    // RESP3 answers booleans, CF.INSERT's -1 (full) too; CF.INFO a map.
    BOOST_CHECK(run({"CF.EXISTS", "k", "a"}, 3) == redis_reply::boolean(true));
    BOOST_CHECK(run({"CF.RESERVE", "n", "2", "BUCKETSIZE", "1", "EXPANSION", "0"}) ==
                redis_reply::simple("OK"));
    const std::vector<std::string> fill{"CF.INSERT", "n", "ITEMS", "a", "b", "c", "d", "e"};
    const auto resp2 = run(fill);
    BOOST_REQUIRE(resp2._kind == redis_reply_kind::array);
    BOOST_CHECK(resp2._elements.back() == redis_reply::integer(-1));
    const auto resp3 = run(fill, 3);
    BOOST_REQUIRE(resp3._kind == redis_reply_kind::array);
    BOOST_CHECK(resp3._elements.back() == redis_reply::boolean(false));
    BOOST_CHECK(run({"CF.ADD", "n", "zz"}) == redis_reply::error("Filter is full"));
    BOOST_CHECK(run({"CF.INFO", "k"}, 3)._kind == redis_reply_kind::map);
    // An expired filter is no key.
    const std::vector<std::string> item{"a"};
    BOOST_CHECK(sm.evaluate_read(redis_command_id::cf_exists, "k", item, 9500) ==
                redis_reply::boolean(false));
}

// Outside the user's mutable prefixes (D11) a filter may be created but
// not changed.
BOOST_FIXTURE_TEST_CASE(the_immutable_rule, fixture) {
    const auto rule = redis_kv_exec_policy::immutable_rule;
    const auto conflict = redis_reply::error("ERR value conflict for an existing key");
    const auto add = [&](redis_command_id id, std::string item, std::vector<std::byte> bits = {}) {
        return exec(id, {"k", "100000", std::move(item)}, rule, std::move(bits));
    };
    BOOST_CHECK(add(redis_command_id::cf_add, "a") == redis_reply::boolean(true));
    BOOST_CHECK(add(redis_command_id::cf_add, "b") == conflict);
    BOOST_CHECK(add(redis_command_id::cf_del, "a") == conflict);
    // A write that changes nothing passes.
    BOOST_CHECK(add(redis_command_id::cf_addnx, "a") == redis_reply::boolean(false));
    BOOST_CHECK(add(redis_command_id::cf_del, "zz") == redis_reply::boolean(false));
    BOOST_CHECK(add(redis_command_id::cf_add, "b", {std::byte{1}}) == redis_reply::boolean(true));
}

// A filter past the collection byte limit is refused before its slots are
// allocated, whether made, grown or loaded.
BOOST_FIXTURE_TEST_CASE(the_byte_limit_refuses_a_filter_past_it, fixture) {
    const auto limit = redis_reply::error(
        "ERR collection exceeds the configured maximum of "
        "1000 bytes");
    BOOST_CHECK(run({"CF.RESERVE", "big", "1073741824"}, 2, 1000) == limit);
    BOOST_CHECK(sm.lookup("big") == nullptr);
    BOOST_CHECK(run({"CF.INSERT", "big", "CAPACITY", "100000", "ITEMS", "a"}, 2, 1000) == limit);
    BOOST_CHECK(run({"CF.ADD", "big", "a"}, 2, 1000) == limit);
    BOOST_CHECK(sm.lookup("big") == nullptr);
    // A filter that would grow past it refuses the item that needs a new
    // filter, and keeps the rest.
    BOOST_CHECK(run({"CF.RESERVE", "k", "4", "BUCKETSIZE", "1", "EXPANSION", "1024"}, 2, 1000) ==
                redis_reply::simple("OK"));
    std::vector<std::string> insert{"CF.INSERT", "k", "ITEMS"};
    for (int i = 0; i < 40; ++i) {
        insert.push_back("i" + std::to_string(i));
    }
    const auto r = run(insert, 2, 1000);
    BOOST_REQUIRE(r._kind == redis_reply_kind::array);
    BOOST_CHECK(r._elements.back() == limit);
    BOOST_CHECK(sm.lookup("k")->_cuckoo->filters() == 1U);
    BOOST_CHECK(run({"CF.ADD", "k", "zz"}, 2, 1000) == limit);
    // A header naming a huge filter is refused before it is allocated.
    auto huge = redis_cuckoo::filter::make(8, 2, 20, 1).header();
    huge[8] = '\0';
    huge[15] = '\x01';  // 2^56 buckets
    BOOST_CHECK(run({"CF.LOADCHUNK", "l", "1", huge}, 2, 1000) == limit);
    BOOST_CHECK(sm.lookup("l") == nullptr);
}

// A filter of 32 filters takes no more items, not even one already there.
BOOST_FIXTURE_TEST_CASE(a_filter_stops_at_32_filters, fixture) {
    BOOST_CHECK(run({"CF.RESERVE", "k", "2", "BUCKETSIZE", "1", "EXPANSION", "1", "MAXITERATIONS",
                     "1"}) == redis_reply::simple("OK"));
    int i = 0;
    while (sm.lookup("k")->_cuckoo->filters() < 32) {
        BOOST_REQUIRE(run({"CF.ADD", "k", "i" + std::to_string(i++)}) == redis_reply::integer(1));
        BOOST_REQUIRE_LT(i, 1000);
    }
    const auto max = redis_reply::error("Maximum expansions reached");
    BOOST_CHECK(run({"CF.ADD", "k", "new"}) == max);
    BOOST_CHECK(run({"CF.ADDNX", "k", "i0"}) == max);
    BOOST_CHECK(run({"CF.INSERT", "k", "ITEMS", "new"}) == max);
    BOOST_CHECK(run({"CF.EXISTS", "k", "i0"}) == redis_reply::integer(1));
    // Deletes compact the newer filters away, and adds come back.
    for (int j = 0; j < i; j += 2) {
        (void)run({"CF.DEL", "k", "i" + std::to_string(j)});
    }
    BOOST_CHECK_LT(sm.lookup("k")->_cuckoo->filters(), 32U);
    BOOST_CHECK(run({"CF.ADD", "k", "new"}) == redis_reply::integer(1));
}

BOOST_FIXTURE_TEST_CASE(filters_survive_snapshots_and_install, fixture) {
    BOOST_CHECK(run({"CF.RESERVE", "k", "4", "BUCKETSIZE", "2", "EXPANSION", "2"}) ==
                redis_reply::simple("OK"));
    std::vector<std::string> insert{"CF.INSERT", "k", "ITEMS"};
    for (int i = 0; i < 60; ++i) {
        insert.push_back("i" + std::to_string(i));
    }
    (void)run(insert);
    (void)run({"CF.DEL", "k", "i3"});
    const auto want = sm.lookup("k")->_cuckoo->encode();
    BOOST_CHECK_GT(sm.lookup("k")->_cuckoo->filters(), 1U);
    sm_type copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    BOOST_REQUIRE(copy.lookup("k") != nullptr);
    BOOST_CHECK(redis_entry_type(*copy.lookup("k")) == redis_value_type::cuckoo);
    BOOST_CHECK(copy.lookup("k")->_cuckoo->encode() == want);

    const auto args = make_redis_install_args("k", *sm.lookup("k"));
    BOOST_CHECK_EQUAL(args[1], "cuckoo");
    auto installed = redis_install_detail::make_entry<redis_kv_value_entry>(
        args[1], 0, args.begin() + 3, args.end());
    BOOST_REQUIRE(installed);
    BOOST_CHECK(installed->_cuckoo->encode() == want);
}

BOOST_AUTO_TEST_CASE(the_binary_form_reads_back_and_refuses_damage) {
    auto f = redis_cuckoo::filter::make(4, 2, 20, 2);
    for (int i = 0; i < 30; ++i) {
        (void)f.insert("i" + std::to_string(i), false, 1U << 20U);
    }
    BOOST_CHECK_GT(f.filters(), 1U);
    const auto bytes = f.encode();
    const auto back = redis_cuckoo::filter::decode(bytes);
    BOOST_REQUIRE(back);
    BOOST_CHECK(*back == f);
    BOOST_CHECK(back->contains("i7"));
    // Every cut and a trailing byte are refused.
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        BOOST_CHECK(!redis_cuckoo::filter::decode(std::string_view(bytes).substr(0, n)));
    }
    BOOST_CHECK(!redis_cuckoo::filter::decode(bytes + "x"));
}

// An add copies the page its slot is in; the rest stay shared with the
// version before it.
BOOST_AUTO_TEST_CASE(versions_share_the_pages_an_add_left_alone) {
    const auto older = redis_cuckoo::filter::make(1000000, 2, 20, 1);
    const auto total = older.bytes();
    auto newer = older;
    BOOST_CHECK(newer.insert("x", false, 1U << 30U) == redis_cuckoo::filter::inserted::yes);
    const auto unshared = older.unshared_bytes(&newer);
    BOOST_CHECK_LE(unshared, redis_cuckoo::k_overhead + redis_cuckoo::k_filter_overhead +
                                 redis_bloom::bitmap::k_page);
    BOOST_CHECK_GT(total, 1000000U);
    BOOST_CHECK_EQUAL(older.unshared_bytes(nullptr), total);
    BOOST_CHECK(!older.contains("x"));
    BOOST_CHECK(newer.contains("x"));
}

// Below level 17 a replica does not know the probabilistic records.
BOOST_AUTO_TEST_CASE(cuckoo_records_wait_for_level_17) {
    fixture f(k_redis_json_level);
    redis_kv_exec_command c;
    c._key = "k";
    c._command_id = static_cast<std::uint16_t>(redis_command_id::cf_add);
    c._now_ms = 1;
    c._args = {"k", "100000", "a"};
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    BOOST_CHECK(f.sm.lookup("k") == nullptr);
}
