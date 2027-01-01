// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_hyperloglog_unit_test.cpp
/// @brief HyperLogLog (.kiro/specs/redis-general-data-types/ task 41,
///        Requirements 41.2 and 41.3): golden/redis/hll_vectors.txt (Redis
///        7.4's own answers to a seeded stream of PFADD, PFCOUNT and PFMERGE
///        calls, with damaged sketches and SET, HSET, DEL and GET around
///        them) replayed the way a front end runs them, the values' bytes
///        compared through GET, then deadlines, the immutable-value rule,
///        the uncached PFCOUNT (D14) and the level-11 gate.

#define BOOST_TEST_MODULE redis_hyperloglog_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_hyperloglog.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>

#include <cstdint>
#include <fstream>
#include <optional>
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

struct fixture {
    sm_type sm;
    std::uint64_t index = 0;
    std::size_t dense_seen = 0;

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

    auto get(const std::string& key) -> redis_reply {
        return sm.evaluate_read(redis_command_id::get, key, {}, 1000);
    }

    auto pfcount(const std::vector<std::string>& keys) -> redis_reply {
        std::vector<std::string> bytes;
        std::vector<std::optional<redis_pfcount_operand>> operands;
        bytes.reserve(keys.size());
        for (const auto& k : keys) {
            const auto e = sm.lookup(k);
            if (!e) {
                operands.emplace_back();
            } else if (redis_entry_type(*e) != redis_value_type::string) {
                operands.emplace_back(redis_pfcount_operand{false, {}});
            } else {
                bytes.push_back(redis_hll_detail::text_of(e->_value));
                operands.emplace_back(redis_pfcount_operand{true, bytes.back()});
            }
        }
        return evaluate_redis_pfcount(operands);
    }

    /// The tool's own calls (see generate_hll_vectors.py): GET, a change,
    /// then SET.
    auto tool_call(const std::vector<std::string>& argv) -> redis_reply {
        const auto got = get(argv[1]);
        if (got._kind != redis_reply_kind::bulk || got._text.size() < 16 ||
            !got._text.starts_with("HYLL")) {
            return redis_reply::simple("SKIP");
        }
        auto body = got._text;
        for (std::size_t i = 8; i < 15; ++i) {
            body[i] = '\0';
        }
        body[15] = static_cast<char>(0x80);
        if (argv[0] == "KYT.CARD") {
            auto n = std::stoull(argv[2]);
            for (std::size_t i = 0; i < 8; ++i) {
                body[8 + i] = static_cast<char>(n & 0xffU);
                n >>= 8U;
            }
        } else {
            const auto& kind = argv[2];
            const auto at = std::stoul(argv[3]);
            const auto value = static_cast<char>(std::stoi(argv[4]));
            if (kind == "byte" && body.size() == 16) {
                body.push_back(value);
            } else if (kind == "byte") {
                body[16 + at % (body.size() - 16)] = value;
            } else if (kind == "enc") {
                body[4] = value;
            } else if (kind == "trunc") {
                body.resize(std::max<std::size_t>(16, body.size() >= at ? body.size() - at : 0));
            } else {
                body.append(at, value);
            }
        }
        return exec(redis_command_id::set, {argv[1], body});
    }

    /// One call as the front end runs it.
    auto run(const std::vector<std::string>& argv) -> redis_reply {
        const auto& name = argv[0];
        if (name.starts_with("KYT.")) {
            return tool_call(argv);
        }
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
            return get(argv[1]);
        }
        std::vector<std::string> args(argv.begin() + 1, argv.end());
        if (name == "PFCOUNT") {
            return pfcount(args);
        }
        const auto id = name == "PFADD" ? redis_command_id::pfadd : redis_command_id::pfmerge;
        auto reply = exec(id, args);
        if (const auto e = sm.lookup(args[0]);
            e && e->_value.size() == redis_hll_detail::k_dense_size &&
            redis_hll_detail::text_of(e->_value).starts_with(std::string("HYLL\0", 5))) {
            ++dense_seen;
        }
        return reply;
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
    for (const char c : s.substr(0, 80)) {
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

/// The generator's hash of a GET reply, a sketch's cache bytes zeroed.
auto masked_hash(std::string reply) -> std::string {
    if (const auto body = reply.find("\r\n"); reply.starts_with('$') && !reply.starts_with("$-1")) {
        const auto start = body + 2;
        if (reply.size() >= start + 16 + 2 && reply.compare(start, 4, "HYLL") == 0) {
            for (std::size_t i = 8; i < 16; ++i) {
                reply[start + i] = '\0';
            }
        }
    }
    std::uint64_t h = 0xcbf29ce484222325ULL;
    for (const char c : reply) {
        h ^= static_cast<unsigned char>(c);
        h *= 0x100000001b3ULL;
    }
    std::ostringstream out;
    out << std::hex;
    out.width(16);
    out.fill('0');
    out << h;
    return out.str();
}

}  // namespace

BOOST_AUTO_TEST_CASE(answers_and_bytes_match_redis_7_4) {
    std::ifstream in(std::string(KYTHIRA_REDIS_GOLDEN_DIR) + "/hll_vectors.txt");
    BOOST_REQUIRE(in);
    fixture f;
    std::string line;
    std::vector<std::string> argv;
    std::size_t cases = 0;
    std::size_t mismatches = 0;
    const auto report = [&](const std::string& got, const std::string& want) {
        ++cases;
        if (got != want && ++mismatches <= 20) {
            std::string call;
            for (std::size_t i = 0; i < argv.size() && i < 6; ++i) {
                call += printable(argv[i]) + " ";
            }
            BOOST_ERROR("case " << cases << ": " << call << "-> " << printable(got) << " want "
                                << printable(want));
        }
    };
    while (std::getline(in, line)) {
        if (line.starts_with("C ")) {
            argv.clear();
            std::istringstream words(line.substr(2));
            std::string w;
            while (words >> w) {
                argv.push_back(unhex(w));
            }
        } else if (line.starts_with("R ")) {
            report(render_redis_reply(f.run(argv), 2), unhex(line.substr(2)));
        } else if (line.starts_with("G ")) {
            report(masked_hash(render_redis_reply(f.run(argv), 2)), line.substr(2));
        }
    }
    BOOST_CHECK_EQUAL(mismatches, 0U);
    BOOST_CHECK_GT(cases, 3000U);
    // The stream turns sketches dense, so both encodings were compared.
    BOOST_CHECK_GT(f.dense_seen, 0U);
}

BOOST_FIXTURE_TEST_CASE(pfadd_and_pfmerge_keep_the_deadline, fixture) {
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "x"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::set, {"k", get("k")._text, "PXAT", "9000"}) ==
                redis_reply::simple("OK"));
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "y"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::pfmerge, {"k", "none"}) == redis_reply::simple("OK"));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::pttl, "k", {}, 1000) ==
                redis_reply::integer(8000));
    BOOST_CHECK(pfcount({"k"}) == redis_reply::integer(2));
    // An expired key is no sketch: PFADD starts a new one.
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "y"}, 0, {}, 9500) == redis_reply::integer(1));
    BOOST_CHECK(sm.evaluate_read(redis_command_id::pttl, "k", {}, 9500) ==
                redis_reply::integer(-1));
}

// D14: PFCOUNT never stores the count, so the value stays as PFADD left
// it, its cache marked stale.
BOOST_FIXTURE_TEST_CASE(pfcount_leaves_the_value_as_it_was, fixture) {
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "a", "b", "c"}) == redis_reply::integer(1));
    const auto before = get("k");
    BOOST_REQUIRE(before._text.size() > 16);
    BOOST_CHECK_EQUAL(static_cast<unsigned char>(before._text[15]) & 0x80U, 0x80U);
    BOOST_CHECK(pfcount({"k"}) == redis_reply::integer(3));
    BOOST_CHECK(get("k") == before);
    // A valid cache is answered as it stands, as Redis does.
    auto cached = before._text;
    cached[8] = 42;
    cached[15] = 0;
    BOOST_CHECK(exec(redis_command_id::set, {"k", cached}) == redis_reply::simple("OK"));
    BOOST_CHECK(pfcount({"k"}) == redis_reply::integer(42));
    BOOST_CHECK(pfcount({"k", "none"}) == redis_reply::integer(3));
}

BOOST_FIXTURE_TEST_CASE(sketches_turn_dense_past_3000_bytes, fixture) {
    std::vector<std::string> args{"k"};
    for (int i = 0; i < 5000; ++i) {
        args.push_back(std::to_string(i));
    }
    BOOST_CHECK(exec(redis_command_id::pfadd, args) == redis_reply::integer(1));
    const auto v = get("k")._text;
    BOOST_CHECK_EQUAL(v.size(), redis_hll_detail::k_dense_size);
    BOOST_CHECK_EQUAL(static_cast<int>(v[4]), 0);
    const auto n = pfcount({"k"});
    BOOST_REQUIRE(n._kind == redis_reply_kind::integer);
    BOOST_CHECK_GT(n._integer, 4900);
    BOOST_CHECK_LT(n._integer, 5100);
    // Merging a dense sketch into a sparse one makes it dense.
    BOOST_CHECK(exec(redis_command_id::pfadd, {"s", "x"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::pfmerge, {"s", "k"}) == redis_reply::simple("OK"));
    BOOST_CHECK_EQUAL(get("s")._text.size(), redis_hll_detail::k_dense_size);
    BOOST_CHECK(pfcount({"s"}) == pfcount({"s", "k"}));
}

// Outside the user's mutable prefixes (D11) a sketch may be created or
// left as it is, but not changed.
BOOST_FIXTURE_TEST_CASE(the_immutable_rule, fixture) {
    const auto rule = redis_kv_exec_policy::immutable_rule;
    const auto conflict = redis_reply::error("ERR value conflict for an existing key");
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "a"}, rule) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "a"}, rule) == redis_reply::integer(0));
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "b"}, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::pfadd, {"k", "b"}, rule, {std::byte{1}}) ==
                redis_reply::integer(1));
    // PFMERGE: the destination is key 0; a merge that adds nothing leaves
    // the value as it was.
    BOOST_CHECK(exec(redis_command_id::pfadd, {"o", "z"}) == redis_reply::integer(1));
    BOOST_CHECK(exec(redis_command_id::pfmerge, {"k", "k"}, rule) == redis_reply::simple("OK"));
    BOOST_CHECK(exec(redis_command_id::pfmerge, {"k", "o"}, rule) == conflict);
    BOOST_CHECK(exec(redis_command_id::pfmerge, {"n", "o"}, rule) == redis_reply::simple("OK"));
    BOOST_CHECK((redis_exec_keys(redis_command_id::pfmerge, {"n", "o", "p"}) ==
                 std::vector<std::string>{"n", "o", "p"}));
}

// Below level 11 a replica does not know the HyperLogLog records.
BOOST_AUTO_TEST_CASE(hll_records_wait_for_level_11) {
    fixture f(k_redis_stream_group_level);
    redis_kv_exec_command c;
    c._key = "k";
    c._command_id = static_cast<std::uint16_t>(redis_command_id::pfadd);
    c._now_ms = 1;
    c._args = {"k", "x"};
    BOOST_CHECK(f.sm.apply(encode_redis_kv_command(c), ++f.index) ==
                redis_v3_apply_result(redis_v3_apply_status::refused_before_gate));
    BOOST_CHECK(f.sm.lookup("k") == nullptr);
    BOOST_CHECK(
        redis_command_needs_bits_level(static_cast<std::uint16_t>(redis_command_id::pfmerge)));
}
