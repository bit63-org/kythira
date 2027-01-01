// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_bitmap_unit_test.cpp
/// @brief The bit commands on strings (.kiro/specs/redis-general-data-types/
///        task 41, Requirement 41.1): golden/redis/bitmap_vectors.txt
///        (Redis 7.4's own answers to a seeded stream of SETBIT, GETBIT,
///        BITCOUNT, BITPOS, BITOP, BITFIELD and BITFIELD_RO calls, with
///        SET, HSET, DEL and GET
///        around them) replayed the way a front end runs them, then the
///        immutable-value rule, deadlines and the level-11 gate.

#define BOOST_TEST_MODULE redis_bitmap_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_bitmap.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>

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

constexpr std::uint64_t k_max_value = 512U * 1024U * 1024U;

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;

    explicit fixture(std::uint16_t level = k_redis_bits_level) {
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

    /// One call as the front end runs it: writes through write_args, reads
    /// with their arguments checked first.
    auto run(const std::vector<std::string>& argv) -> redis_reply {
        const auto& name = argv[0];
        if (name == "SET") {
            return exec(redis_command_id::set, {argv[1], argv[2]});
        }
        if (name == "DEL") {
            return exec(redis_command_id::del, {argv[1]});
        }
        if (name == "HSET") {
            return exec(redis_command_id::hset, {argv[1], "1000000", "1000", argv[2], argv[3]});
        }
        if (name == "GET") {
            return sm.evaluate_read(redis_command_id::get, argv[1], {}, 1000);
        }
        const auto* info = find_redis_command(name);
        BOOST_REQUIRE(info != nullptr);
        const auto id = static_cast<redis_command_id>(info->id);
        if (redis_bitmap_detail::is_bit_write(id)) {
            auto built = redis_bitmap_detail::write_args(id, argv, k_max_value);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return *refusal;
            }
            return exec(id, std::get<std::vector<std::string>>(std::move(built)));
        }
        const std::vector<std::string> args(argv.begin() + 2, argv.end());
        if (auto checked = evaluate_redis_bit_read(std::nullopt, id, args);
            checked && checked->is_error()) {
            return *checked;
        }
        return sm.evaluate_read(id, argv[1], args, 1000);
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

}  // namespace

BOOST_AUTO_TEST_CASE(answers_match_redis_7_4) {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/bitmap_vectors.txt");
    BOOST_REQUIRE(in);
    fixture f;
    std::string line;
    std::vector<std::string> argv;
    std::size_t cases = 0;
    std::size_t mismatches = 0;
    while (std::getline(in, line)) {
        if (line.starts_with("C ")) {
            argv.clear();
            std::istringstream words(line.substr(2));
            std::string w;
            while (words >> w) {
                argv.push_back(unhex(w));
            }
        } else if (line.starts_with("R ")) {
            const auto want = unhex(line.substr(2));
            const auto got = render_redis_reply(f.run(argv), 2);
            ++cases;
            if (got != want && ++mismatches <= 20) {
                std::string call;
                for (const auto& a : argv) {
                    call += printable(a) + " ";
                }
                BOOST_ERROR("case " << cases << ": " << call << "-> " << printable(got) << " want "
                                    << printable(want));
            }
        }
    }
    BOOST_CHECK_EQUAL(mismatches, 0U);
    BOOST_CHECK_GT(cases, 6000U);
}

BOOST_FIXTURE_TEST_CASE(setbit_keeps_the_deadline_and_bitop_clears_it, fixture) {
    BOOST_CHECK(exec(redis_command_id::set, {"k", "a", "PXAT", "9000"}) ==
                redis_reply::simple("OK"));
    BOOST_CHECK(run({"SETBIT", "k", "7", "0"}) == redis_reply::integer(1));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::get, "k", {}, 1000) == redis_reply::bulk("`"));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::pttl, "k", {}, 1000) ==
                redis_reply::integer(8000));
    BOOST_CHECK(run({"BITOP", "OR", "k", "k"}) == redis_reply::integer(1));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::pttl, "k", {}, 1000) ==
                redis_reply::integer(-1));
    // An expired source is absent, so an empty result deletes the
    // destination.
    BOOST_CHECK(exec(redis_command_id::set, {"e", "x", "PXAT", "1500"}) ==
                redis_reply::simple("OK"));
    BOOST_CHECK(exec(redis_command_id::bitop, {"k", "AND", "e"}, 0, {}, 2000) ==
                redis_reply::integer(0));
    BOOST_CHECK(sm.lookup("k") == nullptr);
}

// Outside the user's mutable prefixes (D11) a bit write may create a key
// or leave it as it is, but not change one.
BOOST_FIXTURE_TEST_CASE(the_immutable_rule, fixture) {
    const auto rule = redis_kv_exec_policy::immutable_rule;
    const auto conflict = redis_reply::error("ERR value conflict for an existing key");
    BOOST_CHECK(exec(redis_command_id::setbit, {"k", "1", "1"}, rule) == redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::setbit, {"k", "1", "1"}, rule) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::setbit, {"k", "1", "0"}, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::setbit, {"k", "9", "0"}, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::setbit, {"k", "1", "0"}, rule, {std::byte{1}}) ==
                redis_reply::integer(1));
    // BITOP: the destination is key 0 of the bitmap.
    BOOST_CHECK(exec(redis_command_id::set, {"s", "A"}) == redis_reply::simple("OK"));
    BOOST_CHECK(exec(redis_command_id::bitop, {"k", "OR", "s"}, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::bitop, {"n", "OR", "s"}, rule) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::bitop, {"n", "AND", "s", "s"}, rule) ==
                redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::bitop, {"n", "NOT", "s"}, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::bitop, {"n", "AND", "none"}, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::bitop, {"n", "AND", "none"}, rule, {std::byte{1}}) ==
                redis_reply::integer(0));
    BOOST_CHECK(sm.lookup("n") == nullptr);
    // BITFIELD: reads and unchanged writes pass; a change or growth is
    // refused whole.
    BOOST_CHECK(run({"SET", "b", "A"}) == redis_reply::simple("OK"));
    const auto bitfield = [&](std::vector<std::string> argv) {
        auto built = redis_bitmap_detail::write_args(redis_command_id::bitfield, argv, k_max_value);
        return exec(redis_command_id::bitfield,
                    std::get<std::vector<std::string>>(std::move(built)), rule);
    };
    const auto ints = [](std::vector<std::int64_t> v) {
        std::vector<redis_reply> out;
        for (const auto x : v) {
            out.push_back(redis_reply::integer(x));
        }
        return redis_reply::array(std::move(out));
    };
    BOOST_CHECK(bitfield({"BITFIELD", "b", "GET", "u8", "0", "SET", "u8", "0", "65"}) ==
                ints({65, 65}));
    BOOST_CHECK(bitfield({"BITFIELD", "b", "INCRBY", "u8", "0", "1"}) == conflict);
    BOOST_CHECK(bitfield({"BITFIELD", "b", "SET", "u1", "8", "0"}) == conflict);
    BOOST_CHECK(bitfield({"BITFIELD", "new", "SET", "u8", "0", "1"}) == ints({0}));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::get, "b", {}, 1000) == redis_reply::bulk("A"));
}

BOOST_AUTO_TEST_CASE(the_front_end_value_limit_bounds_offsets) {
    using redis_bitmap_detail::write_args;
    const std::vector<std::string> ok{"SETBIT", "k", "79", "1"};
    const std::vector<std::string> past{"SETBIT", "k", "80", "1"};
    BOOST_CHECK(std::holds_alternative<std::vector<std::string>>(
        write_args(redis_command_id::setbit, ok, 10)));
    BOOST_CHECK(std::get<redis_reply>(write_args(redis_command_id::setbit, past, 10)) ==
                redis_reply::error("ERR bit offset is not an integer or out of range"));
    // The record's normal form: BITOP's destination first, the name in
    // capitals; its keys are the destination and the sources.
    const std::vector<std::string> bitop{"BITOP", "xor", "d", "a", "b"};
    const auto args =
        std::get<std::vector<std::string>>(write_args(redis_command_id::bitop, bitop, 10));
    BOOST_CHECK((args == std::vector<std::string>{"d", "XOR", "a", "b"}));
    BOOST_CHECK((redis_exec_keys(redis_command_id::bitop, args) ==
                 std::vector<std::string>{"d", "a", "b"}));
}

// Below level 11 a replica does not know the bit records: each is refused
// before the gate.
BOOST_AUTO_TEST_CASE(bit_records_wait_for_level_11) {
    fixture f(k_redis_stream_group_level);
    redis_kv_exec_command c;
    c._key = "k";
    c._command_id = static_cast<std::uint16_t>(redis_command_id::setbit);
    c._now_ms = 1;
    c._args = {"k", "1", "1"};
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    BOOST_CHECK(f.sm.lookup("k") == nullptr);
    BOOST_CHECK(
        redis_command_needs_bits_level(static_cast<std::uint16_t>(redis_command_id::bitop)));
    BOOST_CHECK(
        !redis_command_needs_bits_level(static_cast<std::uint16_t>(redis_command_id::xautoclaim)));
}
