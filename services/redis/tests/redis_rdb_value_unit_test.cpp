// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_rdb_value_unit_test.cpp
/// @brief The RDB value codec and `DUMP` envelope case by case
///        (.kiro/specs/redis-general-data-types/ task 43, Requirement 44.1).
///
/// The golden test covers what the reference servers write today. This
/// test covers the rest: every listpack integer width and string-length
/// form at its boundaries, ziplists and zipmaps (which no pinned server
/// writes any more but which older files and `DUMP`s still carry), each
/// encoding choice and threshold of the encoder per format, quicklist node
/// splitting and plain nodes, the `DUMP` footer's checks, and that each
/// kind of malformed blob is refused as `corrupt` rather than read.

#define BOOST_TEST_MODULE redis_rdb_value_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_rdb.hpp>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <tuple>
#include <vector>

namespace {

using namespace kythira;

constexpr rdb_format redis70{rdb_magic::redis, 10};
constexpr rdb_format redis72{rdb_magic::redis, 11};
constexpr rdb_format redis74{rdb_magic::redis, 12};
constexpr rdb_format valkey9{rdb_magic::valkey, 80};

auto bytes(std::initializer_list<int> b) -> std::string {
    std::string out;
    for (const int x : b) {
        out.push_back(static_cast<char>(x));
    }
    return out;
}

/// An RDB string payload around raw bytes (no integer or LZF form).
auto raw_string(const std::string& s) -> std::string {
    std::string out;
    rdb_detail::put_length(out, s.size());
    return out + s;
}

auto expect_error(rdb_error_kind kind, auto&& f) {
    try {
        f();
        BOOST_ERROR("no rdb_error thrown");
    } catch (const rdb_error& e) {
        BOOST_TEST((e.kind() == kind), e.what());
    }
}

/// Damage cut short: `truncated` at the end of input, or `corrupt` where a
/// count claims more than the bytes left.
auto expect_short(auto&& f) {
    try {
        f();
        BOOST_ERROR("no rdb_error thrown");
    } catch (const rdb_error& e) {
        BOOST_TEST((e.kind() == rdb_error_kind::truncated || e.kind() == rdb_error_kind::corrupt),
                   e.what());
    }
}

auto round_trip(const rdb_value& v, rdb_format f) -> rdb_value {
    const auto enc = rdb_encode_value(v, f);
    return rdb_decode_value(f, enc._type, enc._payload);
}

}  // namespace

BOOST_AUTO_TEST_CASE(listpack_integers_and_strings_round_trip_at_every_width) {
    const std::vector<std::string> values = {
        "0",
        "127",
        "128",
        "-1",
        "4095",
        "-4096",
        "4096",
        "-4097",
        "32767",
        "-32768",
        "32768",
        "8388607",
        "-8388608",
        "8388608",
        "2147483647",
        "-2147483648",
        "2147483648",
        "9223372036854775807",
        "-9223372036854775808",
        // Not canonical integers: stay strings.
        "007",
        "+5",
        "-0",
        "1 ",
        "9223372036854775808",
        "",
        std::string(63, 'a'),
        std::string(64, 'b'),
        std::string(4095, 'c'),
        std::string(4096, 'd'),
        std::string(1, '\0'),
    };
    rdb_value_detail::listpack_builder lp;
    for (const auto& v : values) {
        lp.append(v);
    }
    const std::string blob = std::move(lp).finish();
    BOOST_TEST((rdb_value_detail::listpack_entries(blob) == values));
}

BOOST_AUTO_TEST_CASE(listpack_bytes_match_redis_for_a_small_hash) {
    // HSET h f1 v1 f2 2 on Redis 7.2: total 21, count 4, "f1" "v1" as
    // 6-bit strings, 2 as a 7-bit integer.
    rdb_value_detail::listpack_builder lp;
    lp.append("f1");
    lp.append("v1");
    lp.append("f2");
    lp.append("2");
    const auto blob = std::move(lp).finish();
    BOOST_TEST((blob == bytes({21,  0,   0, 0,    4,   0,   0x82, 'f',  '1', 3,   0x82,
                               'v', '1', 3, 0x82, 'f', '2', 3,    0x02, 1,   0xff})));
}

BOOST_AUTO_TEST_CASE(malformed_listpacks_are_refused) {
    rdb_value_detail::listpack_builder lp;
    lp.append("ab");
    lp.append("1000");
    const auto good = std::move(lp).finish();
    BOOST_REQUIRE_EQUAL(rdb_value_detail::listpack_entries(good).size(), 2U);
    const auto refuse = [](std::string b) {
        expect_error(rdb_error_kind::corrupt, [&] { (void)rdb_value_detail::listpack_entries(b); });
    };
    std::string bad = good;
    bad[0] = static_cast<char>(bad[0] + 1);  // total length
    refuse(bad);
    bad = good;
    bad[4] = 3;  // count
    refuse(bad);
    bad = good;
    bad[9] = 9;  // back-length of "ab"
    refuse(bad);
    bad = good;
    bad.back() = 0;  // terminator
    refuse(bad);
    bad = good;
    bad[6] = static_cast<char>(0xf5);  // unknown encoding
    refuse(bad);
    bad = good;
    bad[6] = static_cast<char>(0x8f);  // string longer than the blob
    refuse(bad);
    refuse(good.substr(0, 6));
    // Unknown count (65535) is allowed.
    bad = good;
    bad[4] = static_cast<char>(0xff);
    bad[5] = static_cast<char>(0xff);
    BOOST_TEST(rdb_value_detail::listpack_entries(bad).size() == 2U);
}

BOOST_AUTO_TEST_CASE(ziplists_of_every_encoding_decode) {
    // A ziplist list: "a" (6-bit string), 12 (4-bit immediate), -100 (int8),
    // 1000 (int16), 100000 (int24), 2^31-1 (int32), 2^40 (int64), and a
    // 70-byte string (14-bit length).
    std::string entries;
    std::vector<std::size_t> starts;
    std::size_t prev = 0;
    const auto add = [&](const std::string& enc_and_data) {
        starts.push_back(10 + entries.size());
        std::string e;
        e.push_back(static_cast<char>(prev));
        e += enc_and_data;
        prev = e.size();
        entries += e;
    };
    add(bytes({0x01, 'a'}));
    add(bytes({0xfd}));
    add(bytes({0xfe, 0x9c}));
    add(bytes({0xc0, 0xe8, 0x03}));
    add(bytes({0xf0, 0xa0, 0x86, 0x01}));
    add(bytes({0xd0, 0xff, 0xff, 0xff, 0x7f}));
    add(bytes({0xe0, 0, 0, 0, 0, 0, 1, 0, 0}));
    add(bytes({0x40, 70}) + std::string(70, 'z'));
    std::string zl;
    const std::size_t total = 10 + entries.size() + 1;
    rdb_detail::put_le(zl, total, 4);
    rdb_detail::put_le(zl, starts.back(), 4);
    rdb_detail::put_le(zl, starts.size(), 2);
    zl += entries;
    zl.push_back(static_cast<char>(0xff));
    const std::vector<std::string> want = {
        "a", "12", "-100", "1000", "100000", "2147483647", "1099511627776", std::string(70, 'z')};
    BOOST_TEST((rdb_value_detail::ziplist_entries(zl) == want));

    // As a type-10 list and inside a type-14 quicklist.
    BOOST_TEST(
        (rdb_decode_value(redis72, rdb_type::list_ziplist, raw_string(zl))._elements == want));
    std::string ql;
    rdb_detail::put_length(ql, 2);
    ql += raw_string(zl) + raw_string(zl);
    const auto two = rdb_decode_value(redis72, rdb_type::list_quicklist, ql);
    BOOST_TEST(two._elements.size() == 2 * want.size());

    // Wrong previous-entry length, tail offset and count are refused.
    for (const std::size_t at : {starts[1], std::size_t{4}, std::size_t{8}}) {
        std::string bad = zl;
        bad[at] = static_cast<char>(bad[at] + 1);
        expect_error(rdb_error_kind::corrupt,
                     [&] { (void)rdb_value_detail::ziplist_entries(bad); });
    }

    // A ziplist hash: field/value pairs.
    std::string hz;
    rdb_detail::put_le(hz, 10 + 4 + 4 + 1, 4);
    rdb_detail::put_le(hz, 14, 4);
    rdb_detail::put_le(hz, 2, 2);
    hz += bytes({0, 0x02, 'f', '1', 4, 0x02, 'v', '1', 0xff});
    const auto h = rdb_decode_value(redis72, rdb_type::hash_ziplist, raw_string(hz));
    BOOST_TEST((h._fields == std::vector<rdb_hash_field>{{"f1", "v1", 0}}));
}

BOOST_AUTO_TEST_CASE(zipmaps_decode) {
    // zmlen 2; "a" -> "1" with one free byte; "bb" -> "" with none.
    const auto zm = bytes({2, 1, 'a', 1, 1, '1', 'x', 2, 'b', 'b', 0, 0, 0xff});
    const auto h = rdb_decode_value(redis72, rdb_type::hash_zipmap, raw_string(zm));
    BOOST_TEST((h._fields == std::vector<rdb_hash_field>{{"a", "1", 0}, {"bb", "", 0}}));
    auto bad = zm;
    bad[0] = 3;
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_decode_value(redis72, rdb_type::hash_zipmap, raw_string(bad)); });
}

BOOST_AUTO_TEST_CASE(intsets_choose_the_narrowest_width_and_must_ascend) {
    const auto enc16 = rdb_encode_value(rdb_value::make_set({"3", "-2", "1"}), redis72);
    BOOST_TEST(enc16._type == rdb_type::set_intset);
    const auto blob16 = rdb_decode_string_payload(enc16._payload);
    BOOST_TEST((blob16 == bytes({2, 0, 0, 0, 3, 0, 0, 0, 0xfe, 0xff, 1, 0, 3, 0})));
    for (const auto& [member, width] : std::vector<std::pair<std::string, int>>{
             {"32767", 2}, {"32768", 4}, {"-2147483648", 4}, {"2147483648", 8}}) {
        const auto enc = rdb_encode_value(rdb_value::make_set({"1", member}), redis72);
        BOOST_TEST(rdb_decode_string_payload(enc._payload)[0] == width);
        BOOST_TEST(
            (round_trip(rdb_value::make_set({"1", member}), redis72)._elements.size() == 2U));
    }
    // Not ascending, a bad width, a short blob and an empty one are refused.
    for (const auto& bad :
         {bytes({2, 0, 0, 0, 2, 0, 0, 0, 3, 0, 1, 0}), bytes({2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0}),
          bytes({3, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0}), bytes({2, 0, 0, 0, 2, 0, 0, 0, 1, 0}),
          bytes({2, 0, 0, 0, 0, 0, 0, 0})}) {
        expect_error(rdb_error_kind::corrupt, [&] {
            (void)rdb_decode_value(redis72, rdb_type::set_intset, raw_string(bad));
        });
    }
}

BOOST_AUTO_TEST_CASE(sets_pick_intset_listpack_or_table_by_format_and_size) {
    std::vector<std::string> ints;
    for (int i = 0; i < 512; ++i) {
        ints.push_back(std::to_string(i * 7));
    }
    BOOST_TEST(rdb_encode_value(rdb_value::make_set(ints), redis72)._type == rdb_type::set_intset);
    ints.emplace_back("100000");
    BOOST_TEST(rdb_encode_value(rdb_value::make_set(ints), redis72)._type == rdb_type::set);

    std::vector<std::string> words;
    for (int i = 0; i < 128; ++i) {
        words.push_back("w" + std::to_string(i));
    }
    BOOST_TEST(rdb_encode_value(rdb_value::make_set(words), redis72)._type ==
               rdb_type::set_listpack);
    BOOST_TEST(rdb_encode_value(rdb_value::make_set(words), valkey9)._type ==
               rdb_type::set_listpack);
    // RDB 10 (Redis 7.0) has no set listpack.
    BOOST_TEST(rdb_encode_value(rdb_value::make_set(words), redis70)._type == rdb_type::set);
    words.emplace_back("one-more");
    BOOST_TEST(rdb_encode_value(rdb_value::make_set(words), redis72)._type == rdb_type::set);
    BOOST_TEST(rdb_encode_value(rdb_value::make_set({std::string(65, 'x')}), redis72)._type ==
               rdb_type::set);
    for (const auto f : {redis70, redis72, redis74, valkey9}) {
        BOOST_TEST((round_trip(rdb_value::make_set(words), f) == rdb_value::make_set(words)));
    }
}

BOOST_AUTO_TEST_CASE(hashes_pick_listpack_or_table_and_carry_field_expiry) {
    std::vector<rdb_hash_field> fields;
    for (int i = 0; i < 512; ++i) {
        fields.push_back({"f" + std::to_string(i), std::to_string(i), 0});
    }
    const auto small = rdb_value::make_hash(fields);
    BOOST_TEST(rdb_encode_value(small, redis72)._type == rdb_type::hash_listpack);
    fields.push_back({"f512", "x", 0});
    BOOST_TEST(rdb_encode_value(rdb_value::make_hash(fields), redis72)._type == rdb_type::hash);
    const auto long_value = rdb_value::make_hash({{"f", std::string(65, 'v'), 0}});
    BOOST_TEST(rdb_encode_value(long_value, redis72)._type == rdb_type::hash);

    const auto expiring =
        rdb_value::make_hash({{"a", "1", 4102444800500}, {"b", "2", 0}, {"c", "3", 4102444800900}});
    BOOST_TEST(rdb_encode_value(expiring, redis74)._type == rdb_type::redis_hash_listpack_ex);
    BOOST_TEST(rdb_encode_value(expiring, valkey9)._type == rdb_type::valkey_hash_2);
    for (const auto f : {redis74, valkey9}) {
        BOOST_TEST((round_trip(expiring, f) == expiring));
    }
    auto big = fields;
    big[3]._expire_ms = 4102444801000;
    big[400]._expire_ms = 4102444801007;
    const auto big_expiring = rdb_value::make_hash(big);
    BOOST_TEST(rdb_encode_value(big_expiring, redis74)._type == rdb_type::redis_hash_metadata);
    BOOST_TEST((round_trip(big_expiring, redis74) == big_expiring));
    BOOST_TEST((round_trip(big_expiring, valkey9) == big_expiring));
    // No format before Redis 7.4 / Valkey 9 can carry them.
    for (const auto f : {redis70, redis72}) {
        expect_error(rdb_error_kind::unsupported_type,
                     [&] { (void)rdb_encode_value(expiring, f); });
    }
}

BOOST_AUTO_TEST_CASE(lists_split_into_8k_listpack_nodes_and_plain_nodes) {
    std::vector<std::string> elems;
    for (int i = 0; i < 2000; ++i) {
        elems.push_back("element-" + std::to_string(i));
    }
    elems.insert(elems.begin() + 1000, std::string(8193, 'P'));
    const auto v = rdb_value::make_list(elems);
    rdb_encode_options no_lzf;
    no_lzf._compress = false;
    const auto enc = rdb_encode_value(v, redis72, no_lzf);
    BOOST_TEST(enc._type == rdb_type::list_quicklist_2);
    // Walk the nodes: every packed one is at most 8 KiB, and the big element
    // is a plain node.
    rdb_memory_source src(enc._payload);
    rdb_detail::cursor c(src, 0);
    const auto nodes = c.length();
    int plain = 0;
    for (std::uint64_t n = 0; n < nodes; ++n) {
        const auto container = c.length();
        const auto blob = c.string(std::numeric_limits<std::uint64_t>::max());
        if (container == 1) {
            ++plain;
            BOOST_TEST(blob.size() == 8193U);
        } else {
            BOOST_TEST(container == 2U);
            BOOST_TEST(blob.size() <= 8192U);
        }
    }
    BOOST_TEST(plain == 1);
    BOOST_TEST(nodes > 3U);
    BOOST_TEST((round_trip(v, redis72) == v));
    BOOST_TEST((rdb_decode_value(redis72, enc._type, enc._payload) == v));
}

BOOST_AUTO_TEST_CASE(sorted_sets_pick_listpack_or_zset_2_by_size) {
    const auto z = [](std::vector<rdb_zset_member> m) {
        return rdb_value::make_zset(std::move(m));
    };
    const auto small = z({{"one", 1},
                          {"two", 2.5},
                          {"three", -3},
                          {"top", std::numeric_limits<double>::infinity()}});
    const auto enc = rdb_encode_value(small, redis72);
    BOOST_TEST((enc._type == rdb_type::zset_listpack));
    // Redis 7.4's DUMP of `ZADD z 1 one 2.5 two -3 three inf top`, byte for
    // byte: lowest score first, integral scores as listpack integers.
    BOOST_TEST((enc._payload ==
                bytes({0x2c, 0x2c, 0x00, 0x00, 0x00, 0x08, 0x00, 0x85, 0x74, 0x68, 0x72, 0x65,
                       0x65, 0x06, 0xdf, 0xfd, 0x02, 0x83, 0x6f, 0x6e, 0x65, 0x04, 0x01, 0x01,
                       0x83, 0x74, 0x77, 0x6f, 0x04, 0x83, 0x32, 0x2e, 0x35, 0x04, 0x83, 0x74,
                       0x6f, 0x70, 0x04, 0x83, 0x69, 0x6e, 0x66, 0x04, 0xff})));
    const auto back = round_trip(small, redis72);
    BOOST_TEST((back._kind == rdb_value_kind::zset));
    BOOST_TEST(back._scored.size() == 4U);

    std::vector<rdb_zset_member> many;
    for (int i = 0; i < 200; ++i) {
        many.push_back({"zm" + std::to_string(i), i * 1.25});
    }
    many.push_back({"negzero", -0.0});
    const auto big = rdb_encode_value(z(many), redis74);
    BOOST_TEST((big._type == rdb_type::zset_2));
    const auto big_back = rdb_decode_value(redis74, big._type, big._payload);
    BOOST_TEST(big_back._scored.size() == many.size());
    // ZSET_2 carries the bits, so -0 survives.
    const auto nz =
        std::ranges::find(big_back._scored, std::string("negzero"), &rdb_zset_member::_member);
    BOOST_REQUIRE(nz != big_back._scored.end());
    BOOST_TEST(std::signbit(nz->_score));
    BOOST_TEST(rdb_encode_value(z({{std::string(65, 'x'), 1}}), valkey9)._type == rdb_type::zset_2);

    expect_error(rdb_error_kind::corrupt, [&] { (void)rdb_encode_value(z({}), redis72); });
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_encode_value(z({{"a", 1}, {"a", 2}}), redis72); });
    expect_error(rdb_error_kind::corrupt, [&] {
        (void)rdb_encode_value(z({{"a", std::numeric_limits<double>::quiet_NaN()}}), redis72);
    });
}

BOOST_AUTO_TEST_CASE(strings_use_integer_and_lzf_forms) {
    BOOST_TEST(rdb_encode_value(rdb_value::make_string("-7"), redis72)._payload ==
               bytes({0xc0, 0xf9}));
    const auto lzf = rdb_encode_value(rdb_value::make_string(std::string(100, 'a')), redis72);
    BOOST_TEST(static_cast<std::uint8_t>(lzf._payload[0]) == 0xc3);
    BOOST_TEST((round_trip(rdb_value::make_string(std::string(100, 'a')), redis72)._string ==
                std::string(100, 'a')));
}

BOOST_AUTO_TEST_CASE(duplicates_empties_and_trailing_bytes_are_refused) {
    std::string dup_set;
    rdb_detail::put_length(dup_set, 2);
    dup_set += raw_string("m") + raw_string("m");
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_decode_value(redis72, rdb_type::set, dup_set); });
    std::string dup_hash;
    rdb_detail::put_length(dup_hash, 2);
    dup_hash += raw_string("f") + raw_string("1") + raw_string("f") + raw_string("2");
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_decode_value(redis72, rdb_type::hash, dup_hash); });
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_decode_value(redis72, rdb_type::list, bytes({0})); });
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_decode_value(redis72, rdb_type::string, raw_string("x") + "y"); });
    // A count that claims more items than there are bytes.
    expect_error(rdb_error_kind::corrupt, [&] {
        (void)rdb_decode_value(redis72, rdb_type::list, bytes({0x80, 0x7f, 0xff, 0xff, 0xff}));
    });
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_encode_value(rdb_value::make_set({"a", "a"}), redis72); });
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_encode_value(rdb_value::make_list({}), redis72); });
}

BOOST_AUTO_TEST_CASE(types_kythira_does_not_hold_are_refused_by_name) {
    // A module value whose module id is not RedisJSON's `ReJSON-RL`.
    std::string other;
    rdb_detail::put_length(other, 0x2d0b2d0b0b0b0b0bULL);
    for (const std::uint8_t t : {rdb_type::module_2}) {
        try {
            (void)rdb_decode_value(redis72, t, other);
            BOOST_ERROR("decoded type " << int{t});
        } catch (const rdb_error& e) {
            BOOST_TEST((e.kind() == rdb_error_kind::unsupported_type));
            BOOST_TEST(std::string(e.what()).find(std::string(rdb_type_name(redis72, t))) !=
                       std::string::npos);
        }
    }
    // Types 22-25 mean nothing before RDB 12; 23-25 nothing to Valkey; the
    // Redis 7.4 release candidates' 22/23 are refused.
    expect_error(rdb_error_kind::unsupported_type, [] { (void)rdb_decode_value(redis72, 22, ""); });
    expect_error(rdb_error_kind::unsupported_type, [] { (void)rdb_decode_value(valkey9, 25, ""); });
    expect_error(rdb_error_kind::unsupported_type, [] { (void)rdb_decode_value(redis74, 23, ""); });
}

BOOST_AUTO_TEST_CASE(dump_envelope_checks_crc_and_version) {
    const auto v = rdb_value::make_list({"a", "b"});
    const auto dump = rdb_dump_value(v);
    const auto parts = rdb_dump_unwrap(dump);
    BOOST_TEST((parts._format == rdb_dump_default_format));
    BOOST_TEST(parts._type == rdb_type::list_quicklist_2);
    BOOST_TEST((rdb_restore_value(dump) == v));

    auto bad = dump;
    bad[2] = static_cast<char>(bad[2] ^ 1);
    expect_error(rdb_error_kind::checksum_mismatch, [&] { (void)rdb_dump_unwrap(bad); });
    expect_error(rdb_error_kind::truncated, [&] { (void)rdb_dump_unwrap(dump.substr(0, 10)); });

    // A string payload means the same in every version.
    const auto s = rdb_value::make_string("payload");
    const auto enc = rdb_encode_value(s, redis72);
    for (const std::uint16_t version : {8, 13, 79, 81}) {
        rdb_format f{rdb_magic::redis, version};
        const auto w = rdb_dump_wrap(enc._type, enc._payload, f);
        expect_error(rdb_error_kind::unsupported_version, [&] { (void)rdb_dump_unwrap(w); });
    }
    for (const std::uint16_t version : {9, 10, 11, 12, 80}) {
        const auto w = rdb_dump_wrap(enc._type, enc._payload, {rdb_magic::redis, version});
        const auto p = rdb_dump_unwrap(w);
        BOOST_TEST(p._format._version == version);
        BOOST_TEST((p._format._magic == (version == 80 ? rdb_magic::valkey : rdb_magic::redis)));
        BOOST_TEST((rdb_restore_value(w) == s));
    }
    // Hand-built DUMP of SET k hello on Redis 7.2.
    const auto hello = rdb_dump_value(rdb_value::make_string("hello"), redis72);
    BOOST_TEST(hello.substr(0, 9) == bytes({0x00, 0x05, 'h', 'e', 'l', 'l', 'o', 11, 0}));
    // Kythira writes RDB 10-12 and 80 only.
    expect_error(rdb_error_kind::unsupported_version,
                 [&] { (void)rdb_encode_value(v, {rdb_magic::redis, 9}); });
}

namespace {

/// A stream node's listpack from its elements, as Redis lays them out.
auto stream_node(const std::vector<std::string>& elements) -> std::string {
    rdb_value_detail::listpack_builder lp;
    for (const auto& e : elements) {
        lp.append(e);
    }
    return std::move(lp).finish();
}

/// A stream payload: the nodes (master ID, listpack), then `meta` as RDB
/// lengths (length, last ID, then for types 19+ first ID, largest deleted
/// ID and entries-added, then the consumer group count).
auto stream_payload(const std::vector<std::pair<redis_stream_id, std::string>>& nodes,
                    const std::vector<std::uint64_t>& meta) -> std::string {
    std::string out;
    rdb_detail::put_length(out, nodes.size());
    for (const auto& [id, lp] : nodes) {
        rdb_detail::put_string(out, rdb_value_detail::stream_node_key(id), false);
        rdb_detail::put_string(out, lp, false);
    }
    for (const auto n : meta) {
        rdb_detail::put_length(out, n);
    }
    return out;
}

}  // namespace

// Two entries in one node: the first with the master's fields (SAMEFIELDS),
// the second with its own, and a deleted one between them that decoding
// drops. Type 15 gets Redis's load-time metadata; 19 carries its own.
BOOST_AUTO_TEST_CASE(streams_decode_their_nodes) {
    const auto node = stream_node({"2", "1", "1", "f",  "0",                        // master
                                   "2", "0", "0", "v1", "4",                        // 5-1 f v1
                                   "3", "0", "1", "v2", "4",                        // 5-2 deleted
                                   "0", "2", "0", "2",  "a", "1", "b", "2", "8"});  // 7-1
    rdb_stream want;
    want._entries = {{{5, 1}, {"f", "v1"}}, {{7, 1}, {"a", "1", "b", "2"}}};
    want._last_id = {9, 0};
    want._first_id = {5, 1};
    want._entries_added = 2;
    const auto v15 = rdb_decode_value(rdb_format{rdb_magic::redis, 9}, rdb_type::stream_listpacks,
                                      stream_payload({{{5, 1}, node}}, {2, 9, 0, 0}));
    BOOST_TEST((v15._kind == rdb_value_kind::stream));
    BOOST_TEST((v15._stream == want));
    want._first_id = {4, 0};
    want._max_deleted_id = {5, 2};
    want._entries_added = 3;
    const auto v19 =
        rdb_decode_value(redis72, rdb_type::stream_listpacks_2,
                         stream_payload({{{5, 1}, node}}, {2, 9, 0, 4, 0, 5, 2, 3, 0}));
    BOOST_TEST((v19._stream == want));
    // Encoding writes no tombstone and decodes back to the same stream,
    // type 19 for RDB 10 and 21 after it.
    for (const auto f : {rdb_format{rdb_magic::redis, 10}, redis72}) {
        const auto enc = rdb_encode_value(v19, f);
        BOOST_TEST(enc._type == (f._version == 10 ? rdb_type::stream_listpacks_2
                                                  : rdb_type::stream_listpacks_3));
        BOOST_TEST((rdb_decode_value(f, enc._type, enc._payload) == v19));
    }
    // An empty stream is a key with no nodes.
    rdb_stream empty;
    empty._last_id = {1, 1};
    empty._entries_added = 1;
    const auto e = rdb_encode_value(rdb_value::make_stream(empty), redis72);
    BOOST_TEST((rdb_decode_value(redis72, e._type, e._payload)._stream == empty));
}

namespace {

/// A stream with two groups: `g` with entries 5-0 (alice, delivered
/// twice) and 6-0 (bob) pending, and `h` with none and an unknown
/// entries-read, as Redis writes them after the stream's metadata.
auto grouped_stream() -> rdb_stream {
    rdb_stream st;
    st._entries = {{{5, 0}, {"f", "v"}}, {{6, 0}, {"f", "w"}}};
    st._last_id = {6, 0};
    st._first_id = {5, 0};
    st._entries_added = 2;
    redis_stream_group g;
    g._last_id = {6, 0};
    g._entries_read = 2;
    g._pel.emplace(redis_stream_id{5, 0}, redis_stream_nack{"alice", 1700000000000, 2});
    g._pel.emplace(redis_stream_id{6, 0}, redis_stream_nack{"bob", 1700000000100, 1});
    g._consumers.emplace("alice", redis_stream_consumer{1700000000200, 1700000000000});
    g._consumers.emplace("bob", redis_stream_consumer{1700000000100, 1700000000100});
    g._consumers.emplace("carol", redis_stream_consumer{1700000000300, -1});
    st._groups.emplace("g", std::move(g));
    redis_stream_group h;
    h._entries_read = redis_stream_group::k_invalid_entries_read;
    st._groups.emplace("h", std::move(h));
    return st;
}

/// The groups of `grouped_stream` as a type-`type` payload writes them.
auto grouped_groups(std::uint8_t type) -> std::string {
    std::string out;
    const auto millis = [&](std::uint64_t t) { rdb_detail::put_le(out, t, 8); };
    const auto id = [&](redis_stream_id i) { out += rdb_value_detail::stream_node_key(i); };
    rdb_detail::put_length(out, 2);
    rdb_detail::put_string(out, "g", false);
    rdb_detail::put_length(out, 6);
    rdb_detail::put_length(out, 0);
    if (type != rdb_type::stream_listpacks) {
        rdb_detail::put_length(out, 2);
    }
    rdb_detail::put_length(out, 2);
    id({5, 0});
    millis(1700000000000);
    rdb_detail::put_length(out, 2);
    id({6, 0});
    millis(1700000000100);
    rdb_detail::put_length(out, 1);
    rdb_detail::put_length(out, 3);
    for (const auto& [name, seen, active, owned] : std::vector<
             std::tuple<std::string, std::int64_t, std::int64_t, std::vector<redis_stream_id>>>{
             {"alice", 1700000000200, 1700000000000, {{5, 0}}},
             {"bob", 1700000000100, 1700000000100, {{6, 0}}},
             {"carol", 1700000000300, -1, {}}}) {
        rdb_detail::put_string(out, name, false);
        millis(static_cast<std::uint64_t>(seen));
        if (type == rdb_type::stream_listpacks_3) {
            millis(static_cast<std::uint64_t>(active));
        }
        rdb_detail::put_length(out, owned.size());
        for (const auto& i : owned) {
            id(i);
        }
    }
    rdb_detail::put_string(out, "h", false);
    rdb_detail::put_length(out, 0);
    rdb_detail::put_length(out, 0);
    if (type != rdb_type::stream_listpacks) {
        rdb_detail::put_length(out, std::numeric_limits<std::uint64_t>::max());
    }
    rdb_detail::put_length(out, 0);
    rdb_detail::put_length(out, 0);
    return out;
}

auto grouped_payload(std::uint8_t type) -> std::string {
    const auto node =
        stream_node({"2", "0", "1", "f", "0", "2", "0", "0", "v", "4", "2", "1", "0", "w", "4"});
    std::vector<std::uint64_t> meta{2, 6, 0};
    if (type != rdb_type::stream_listpacks) {
        meta.insert(meta.end(), {5, 0, 0, 0, 2});
    }
    auto out = stream_payload({{{5, 0}, node}}, meta);
    return out + grouped_groups(type);
}

}  // namespace

// Task 40: consumer groups, their pending entries and consumers, in all
// three stream types. Type 19 carries no active time (Redis then takes
// the seen time) and type 15 no entries-read either (Redis estimates it).
BOOST_AUTO_TEST_CASE(streams_keep_their_consumer_groups) {
    const auto want = grouped_stream();
    const auto v21 = rdb_decode_value(redis72, rdb_type::stream_listpacks_3,
                                      grouped_payload(rdb_type::stream_listpacks_3));
    BOOST_TEST((v21._stream == want));
    BOOST_TEST(rdb_encode_value(v21, redis72)._payload ==
               grouped_payload(rdb_type::stream_listpacks_3));

    auto seen_active = want;
    for (auto& [name, g] : seen_active._groups) {
        for (auto& [consumer, k] : g._consumers) {
            k._active_time = k._seen_time;
        }
    }
    const rdb_format redis70{rdb_magic::redis, 10};
    const auto v19 = rdb_decode_value(redis70, rdb_type::stream_listpacks_2,
                                      grouped_payload(rdb_type::stream_listpacks_2));
    BOOST_TEST((v19._stream == seen_active));
    BOOST_TEST(rdb_encode_value(v19, redis70)._payload ==
               grouped_payload(rdb_type::stream_listpacks_2));

    // Type 15: the first ID from the entries, entries-added the length,
    // and each group's entries-read estimated from its last ID.
    const auto v15 = rdb_decode_value(rdb_format{rdb_magic::redis, 9}, rdb_type::stream_listpacks,
                                      grouped_payload(rdb_type::stream_listpacks));
    BOOST_TEST(v15._stream._groups.at("g")._entries_read == 2);
    BOOST_TEST(v15._stream._groups.at("h")._entries_read == 0);
    BOOST_TEST(v15._stream._groups.at("g")._consumers.at("carol")._active_time == 1700000000300);
}

BOOST_AUTO_TEST_CASE(damaged_consumer_groups_are_refused) {
    const auto type = rdb_type::stream_listpacks_3;
    const auto corrupt = [&](const rdb_stream& st) {
        // Encode the damage by hand through the encoder, then decode.
        const auto enc = rdb_encode_value(rdb_value::make_stream(st), redis72);
        expect_error(rdb_error_kind::corrupt,
                     [&] { (void)rdb_decode_value(redis72, type, enc._payload); });
    };
    // A pending entry no consumer owns.
    auto st = grouped_stream();
    st._groups.at("g")._pel.at({6, 0})._consumer = "nobody";
    corrupt(st);
    // A consumer naming an entry the group does not have pending: written
    // by hand, since the encoder derives each consumer's entries.
    auto payload = grouped_payload(type);
    const auto at = payload.find(rdb_value_detail::stream_node_key({6, 0}), payload.size() - 60);
    BOOST_REQUIRE(at != std::string::npos);
    payload.replace(at, 16, rdb_value_detail::stream_node_key({7, 0}));
    expect_error(rdb_error_kind::corrupt, [&] { (void)rdb_decode_value(redis72, type, payload); });
    // Truncated anywhere in the groups.
    const auto whole = grouped_payload(type);
    const auto groups_at = whole.size() - grouped_groups(type).size();
    for (std::size_t cut = groups_at; cut < whole.size(); ++cut) {
        expect_short([&] { (void)rdb_decode_value(redis72, type, whole.substr(0, cut)); });
    }
}

BOOST_AUTO_TEST_CASE(damaged_streams_are_refused) {
    const auto one = [](std::vector<std::string> lp) {
        return stream_payload({{{5, 0}, stream_node(lp)}}, {1, 5, 0, 5, 0, 0, 0, 1, 0});
    };
    const std::vector<std::string> good{"1", "0", "1", "f", "0", "2", "0", "0", "v", "4"};
    BOOST_TEST((rdb_decode_value(redis72, rdb_type::stream_listpacks_3, one(good))._kind ==
                rdb_value_kind::stream));
    const auto corrupt = [&](const std::string& payload) {
        expect_error(rdb_error_kind::corrupt, [&] {
            (void)rdb_decode_value(redis72, rdb_type::stream_listpacks_3, payload);
        });
    };
    auto bad = good;
    bad.back() = "5";  // lp-count
    corrupt(one(bad));
    bad = good;
    bad[0] = "2";  // live count
    corrupt(one(bad));
    bad = good;
    bad[5] = "8";  // unknown flags
    corrupt(one(bad));
    bad = good;
    bad[4] = "1";  // master terminator
    corrupt(one(bad));
    bad = good;
    bad.emplace_back("x");  // bytes after the entries
    corrupt(one(bad));
    // A node key that is not 16 bytes.
    std::string short_key;
    rdb_detail::put_length(short_key, 1);
    rdb_detail::put_string(short_key, "12345678", false);
    rdb_detail::put_string(short_key, stream_node(good), false);
    corrupt(short_key);
    // An empty listpack, the length, an entry above the last ID, nodes and
    // entries out of order.
    corrupt(stream_payload({{{5, 0}, stream_node({})}}, {0, 5, 0, 0, 0, 0, 0, 0, 0}));
    corrupt(stream_payload({{{5, 0}, stream_node(good)}}, {2, 5, 0, 5, 0, 0, 0, 1, 0}));
    corrupt(stream_payload({{{5, 0}, stream_node(good)}}, {1, 4, 0, 5, 0, 0, 0, 1, 0}));
    corrupt(stream_payload({{{5, 0}, stream_node(good)}, {{5, 0}, stream_node(good)}},
                           {2, 5, 0, 5, 0, 0, 0, 2, 0}));
    corrupt(stream_payload({{{5, 0},
                             stream_node({"2", "0", "1", "f", "0", "2", "1", "0", "v", "4", "2",
                                          "0", "0", "v", "4"})}},
                           {2, 6, 0, 5, 0, 0, 0, 2, 0}));
    // A group count with no group after it.
    std::string grouped = one(good);
    grouped.back() = '\x01';
    expect_short([&] { (void)rdb_decode_value(redis72, rdb_type::stream_listpacks_3, grouped); });
    // The encoder refuses what Redis could not hold.
    rdb_stream unordered;
    unordered._entries = {{{5, 1}, {"f", "v"}}, {{5, 0}, {"f", "v"}}};
    unordered._last_id = {9, 9};
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_encode_value(rdb_value::make_stream(unordered), redis72); });
    rdb_stream fieldless;
    fieldless._entries = {{{5, 1}, {}}};
    fieldless._last_id = {9, 9};
    expect_error(rdb_error_kind::corrupt,
                 [&] { (void)rdb_encode_value(rdb_value::make_stream(fieldless), redis72); });
}
