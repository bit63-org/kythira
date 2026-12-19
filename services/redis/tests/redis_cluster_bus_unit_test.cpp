// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_cluster_bus_unit_test.cpp
/// @brief The cluster bus codec's own cases
///        (.kiro/specs/redis-migration-tooling/ task 12; Requirements 15.1,
///        15.7): every message type round trips, every length a Redis node
///        checks is checked, a stream splits into frames whatever the read
///        sizes, and the pinned version table admits and refuses peers.

#define BOOST_TEST_MODULE redis_cluster_bus_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster_bus.hpp>

#include <string>

using namespace kythira;

namespace {

const std::string k_sender = "57b2b40d345aa895f8d1a5834eb4942e32ff2e22";
const std::string k_other = "b7ea6e854a9c513fa2de1e130572cb7aff754e01";

auto header() -> redis_bus_header {
    redis_bus_header h;
    h._port = 7000;
    h._current_epoch = 9;
    h._config_epoch = 4;
    h._offset = 123456789012ULL;
    h._sender = redis_bus_id(k_sender);
    redis_bus_set_slot(h._slots, 0, true);
    redis_bus_set_slot(h._slots, 5461, true);
    redis_bus_set_slot(h._slots, 16383, true);
    h._ip = "10.1.2.3";
    h._secondary_port = 0;
    h._bus_port = 17000;
    h._flags = redis_bus_node_flag::primary | redis_bus_node_flag::myself;
    h._message_flags = {redis_bus_message_flag::ext_data, 0, 0};
    return h;
}

auto ping() -> redis_bus_message {
    redis_bus_message m;
    m._type = static_cast<std::uint16_t>(redis_bus_type::ping);
    m._header = header();
    redis_bus_ping p;
    redis_bus_gossip g;
    g._node = redis_bus_id(k_other);
    g._ping_sent = 0;
    g._pong_received = 1766120000;
    g._ip = "10.1.2.4";
    g._port = 7001;
    g._bus_port = 17001;
    g._flags = redis_bus_node_flag::replica;
    p._gossip.push_back(g);
    p._extensions.emplace_back(redis_bus_ext_hostname{"kythira-1"});
    p._extensions.emplace_back(redis_bus_ext_human_nodename{"kythira-1"});
    p._extensions.emplace_back(redis_bus_ext_forgotten_node{redis_bus_id(k_other), 55});
    p._extensions.emplace_back(redis_bus_ext_shard_id{redis_bus_id(k_sender)});
    m._payload = p;
    return m;
}

auto with_type(redis_bus_type t, redis_bus_payload p) -> redis_bus_message {
    redis_bus_message m;
    m._type = static_cast<std::uint16_t>(t);
    m._header = header();
    m._payload = std::move(p);
    return m;
}

void set32(std::string& f, std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) {
        f[at + static_cast<std::size_t>(i)] = static_cast<char>((v >> (24U - 8U * i)) & 0xFFU);
    }
}

void set16(std::string& f, std::size_t at, std::uint16_t v) {
    f[at] = static_cast<char>(v >> 8U);
    f[at + 1] = static_cast<char>(v & 0xFFU);
}

auto error_of(const std::string& f, const redis_bus_dialect& d = {}) -> redis_bus_error_kind {
    auto m = redis_bus_decode(f, d);
    BOOST_REQUIRE(!m.has_value());
    return m.error()._kind;
}

}  // namespace

BOOST_AUTO_TEST_CASE(header_layout_is_the_documented_one) {
    const auto f = redis_bus_encode(with_type(redis_bus_type::mfstart, std::monostate{}));
    BOOST_REQUIRE_EQUAL(f.size(), redis_bus_header_size);
    BOOST_TEST(f.substr(0, 4) == "RCmb");
    BOOST_TEST(f.substr(40, 40) == k_sender);
    BOOST_TEST(static_cast<unsigned char>(f[80]) == 0x01U);        // slot 0
    BOOST_TEST(static_cast<unsigned char>(f[80 + 682]) == 0x20U);  // slot 5461 = 682*8+5
    BOOST_TEST(static_cast<unsigned char>(f[80 + 2047]) == 0x80U);
    BOOST_TEST(f.substr(2128, 40) == std::string(40, '\0'));
    BOOST_TEST(f.substr(2168, 8) == "10.1.2.3");
    BOOST_TEST(f[2176] == '\0');
    BOOST_TEST(static_cast<unsigned char>(f[2248]) == 17000U >> 8U);
    BOOST_TEST(static_cast<unsigned char>(f[2251]) == 0x11U);
    BOOST_TEST(static_cast<unsigned char>(f[2253]) == redis_bus_message_flag::ext_data);
}

BOOST_AUTO_TEST_CASE(every_type_round_trips) {
    redis_bus_update u;
    u._config_epoch = 12;
    u._node = redis_bus_id(k_other);
    redis_bus_set_slot(u._slots, 42, true);
    std::vector<redis_bus_message> all{
        ping(),
        with_type(redis_bus_type::pong, std::get<redis_bus_ping>(ping()._payload)),
        with_type(redis_bus_type::meet, redis_bus_ping{}),
        with_type(redis_bus_type::fail, redis_bus_fail{redis_bus_id(k_other)}),
        with_type(redis_bus_type::publish, redis_bus_publish{"chan", std::string("m\0x", 3)}),
        with_type(redis_bus_type::publishshard, redis_bus_publish{"{a}b", ""}),
        with_type(redis_bus_type::failover_auth_request, std::monostate{}),
        with_type(redis_bus_type::failover_auth_ack, std::monostate{}),
        with_type(redis_bus_type::update, u),
        with_type(redis_bus_type::mfstart, std::monostate{}),
        with_type(redis_bus_type::module, redis_bus_module{0x1234567890ULL, 7, "payload"}),
    };
    all.back()._header._replica_of = redis_bus_id(k_other);
    for (const auto& m : all) {
        BOOST_TEST_CONTEXT("type " << m._type) {
            const auto f = redis_bus_encode(m);
            auto back = redis_bus_decode(f);
            BOOST_REQUIRE_MESSAGE(back.has_value(), (back ? "" : back.error()._what));
            BOOST_TEST((*back == m));
            BOOST_TEST(redis_bus_encode(*back) == f);
        }
    }
}

BOOST_AUTO_TEST_CASE(data_lengths_follow_each_type) {
    BOOST_TEST(redis_bus_encode(with_type(redis_bus_type::fail, redis_bus_fail{})).size() ==
               redis_bus_header_size + 40);
    BOOST_TEST(
        redis_bus_encode(with_type(redis_bus_type::publish, redis_bus_publish{"ab", "c"})).size() ==
        redis_bus_header_size + 8 + 3);
    BOOST_TEST(redis_bus_encode(with_type(redis_bus_type::update, redis_bus_update{})).size() ==
               redis_bus_header_size + 8 + 40 + 2048);
    BOOST_TEST(
        redis_bus_encode(with_type(redis_bus_type::module, redis_bus_module{1, 2, "xy"})).size() ==
        redis_bus_header_size + 13 + 2);
    // One gossip entry, then extensions of 24 (8 + "kythira-1" and its NUL,
    // padded to 8), 24, 56 and 48 bytes.
    BOOST_TEST(redis_bus_encode(ping()).size() == redis_bus_header_size + 104 + 24 + 24 + 56 + 48);
}

BOOST_AUTO_TEST_CASE(light_frames_match_what_valkey_sends) {
    // A Valkey 8.0 PUBLISH of "hello" on "kyt-channel" to a peer that
    // advertised light-header support (captured).
    const std::string captured(
        "RCmb\x00\x00\x00\x28\x00\x01\x00\x00\x80\x04\x00\x00"
        "\x00\x00\x00\x0b\x00\x00\x00\x05kyt-channelhello",
        40);
    auto m = redis_bus_decode(captured, {redis_bus_flavour::valkey, 8, 0});
    BOOST_REQUIRE(m.has_value());
    BOOST_TEST(m->_light);
    BOOST_TEST((m->type() == redis_bus_type::publish));
    const auto& p = std::get<redis_bus_publish>(m->_payload);
    BOOST_TEST(p._channel == "kyt-channel");
    BOOST_TEST(p._message == "hello");
    BOOST_TEST(redis_bus_encode(*m) == captured);
    // Only pub/sub and module messages may be light.
    auto bad = captured;
    bad[13] = 0x00;  // light PING
    BOOST_TEST((error_of(bad) == redis_bus_error_kind::malformed));
}

BOOST_AUTO_TEST_CASE(unknown_types_and_extensions_are_kept_not_refused) {
    auto m = with_type(redis_bus_type::ping, std::monostate{});
    m._type = 11;  // Valkey unstable's FAILOVER_AUTH_NACK, say
    m._payload = redis_bus_unknown{"whatever"};
    auto back = redis_bus_decode(redis_bus_encode(m));
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == m));

    auto p = ping();
    std::get<redis_bus_ping>(p._payload)
        ._extensions.emplace_back(redis_bus_ext_unknown{9, std::string(8, 'z')});
    auto f = redis_bus_encode(p);
    auto q = redis_bus_decode(f);
    BOOST_REQUIRE(q.has_value());
    BOOST_TEST((*q == p));
    // Ids 4-7 depend on the flavour: unknown to Redis 7.x and Valkey 8.x.
    auto v = ping();
    std::get<redis_bus_ping>(v._payload)
        ._extensions.emplace_back(redis_bus_ext_client_port{false, 6379});
    const auto vf = redis_bus_encode(v);
    auto as_valkey9 = redis_bus_decode(vf, {redis_bus_flavour::valkey, 9, 0});
    BOOST_REQUIRE(as_valkey9.has_value());
    BOOST_TEST((*as_valkey9 == v));
    auto as_redis = redis_bus_decode(vf, {redis_bus_flavour::redis, 8, 4});
    BOOST_REQUIRE(as_redis.has_value());
    const auto& last = std::get<redis_bus_ping>(as_redis->_payload)._extensions.back();
    BOOST_TEST(std::get<redis_bus_ext_unknown>(last)._type == 6U);
    BOOST_TEST(redis_bus_encode(*as_redis) == vf);
}

BOOST_AUTO_TEST_CASE(bad_frames_are_refused_for_the_right_reason) {
    const auto good = redis_bus_encode(ping());
    {
        auto f = good;
        f[0] = 'X';
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_signature));
    }
    {
        auto f = good;
        set16(f, 8, 2);
        BOOST_TEST((error_of(f) == redis_bus_error_kind::unsupported_version));
    }
    {
        auto f = good + "x";
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));  // length field disagrees
        set32(f, 4, static_cast<std::uint32_t>(f.size()));
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));  // trailing byte
    }
    {
        auto f = good;
        set16(f, 14, 40);  // 40 gossip entries do not fit
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));
    }
    {
        auto f = good;
        set32(f, redis_bus_header_size + 104, 12);  // extension length not a multiple of 8
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));
        set32(f, redis_bus_header_size + 104, 4096);  // past the end
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));
    }
    {
        auto f = good;
        f[redis_bus_header_size + 104 + 7] = 1;  // extension padding
        BOOST_TEST((error_of(f) == redis_bus_error_kind::malformed));
    }
    {
        auto f = good;
        std::fill_n(f.begin() + redis_bus_header_size + 104 + 8, 16, 'a');  // hostname, no NUL
        BOOST_TEST((error_of(f) == redis_bus_error_kind::malformed));
    }
    {
        auto f = good;
        f[40] = 'G';  // sender id not hex
        BOOST_TEST((error_of(f) == redis_bus_error_kind::malformed));
        f[40] = 'A';  // upper case is not a node id either
        BOOST_TEST((error_of(f) == redis_bus_error_kind::malformed));
    }
    {
        auto f = good;
        std::fill_n(f.begin() + 2168, redis_bus_ip_size, '1');  // IP with no NUL
        BOOST_TEST((error_of(f) == redis_bus_error_kind::malformed));
    }
    {
        auto f = good;
        f[redis_bus_header_size] = 'Q';  // gossip node id
        BOOST_TEST((error_of(f) == redis_bus_error_kind::malformed));
    }
    {
        // Extensions present but the flag says none: the bytes are unexplained.
        auto f = good;
        f[2253] = 0;
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));
    }
    {
        auto f = redis_bus_encode(with_type(redis_bus_type::publish, redis_bus_publish{"a", "b"}));
        set32(f, redis_bus_header_size, 5);  // channel length past the data
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));
    }
    {
        auto f = redis_bus_encode(with_type(redis_bus_type::failover_auth_ack, std::monostate{}));
        f += "x";
        set32(f, 4, static_cast<std::uint32_t>(f.size()));
        BOOST_TEST((error_of(f) == redis_bus_error_kind::bad_length));
    }
    {
        auto f = redis_bus_encode(with_type(redis_bus_type::fail, redis_bus_fail{}));
        BOOST_TEST((error_of(f) == redis_bus_error_kind::malformed));  // all-zero id
    }
}

BOOST_AUTO_TEST_CASE(frame_lengths_are_checked_before_buffering) {
    BOOST_TEST(!redis_bus_frame_length("").value().has_value());
    BOOST_TEST(!redis_bus_frame_length("RC").value().has_value());
    BOOST_TEST(!redis_bus_frame_length("RCmb\x00").value().has_value());
    BOOST_TEST((redis_bus_frame_length("RX").error()._kind == redis_bus_error_kind::bad_signature));
    BOOST_TEST((redis_bus_frame_length(std::string("RCmb\x00\x00\x00\x08", 8)).error()._kind ==
                redis_bus_error_kind::bad_length));
    BOOST_TEST((redis_bus_frame_length(std::string("RCmb\x10\x00\x00\x00", 8)).error()._kind ==
                redis_bus_error_kind::too_long));
    BOOST_TEST(
        (redis_bus_frame_length(std::string("RCmb\x00\x00\x10\x00", 8), 4095).error()._kind ==
         redis_bus_error_kind::too_long));
    BOOST_TEST(redis_bus_frame_length(std::string("RCmb\x00\x00\x08\xd0", 8)).value().value() ==
               2256U);
}

BOOST_AUTO_TEST_CASE(a_stream_splits_into_frames_at_any_read_size) {
    const auto a = redis_bus_encode(ping());
    const auto b =
        redis_bus_encode(with_type(redis_bus_type::fail, redis_bus_fail{redis_bus_id(k_other)}));
    const auto c =
        redis_bus_encode(with_type(redis_bus_type::publish, redis_bus_publish{"x", "y"}));
    const auto stream = a + b + c;
    for (std::size_t step : {1U, 7U, 100U, 2256U, 100000U}) {
        BOOST_TEST_CONTEXT("step " << step) {
            redis_bus_reader r;
            std::vector<std::uint16_t> types;
            for (std::size_t at = 0; at < stream.size(); at += step) {
                r.feed(std::string_view(stream).substr(at, step));
                while (true) {
                    auto m = r.next();
                    BOOST_REQUIRE(m.has_value());
                    if (!m->has_value()) {
                        break;
                    }
                    types.push_back((*m)->_type);
                }
            }
            BOOST_TEST(types == (std::vector<std::uint16_t>{0, 3, 4}),
                       boost::test_tools::per_element());
            BOOST_TEST(r.buffered() == 0U);
        }
    }
    redis_bus_reader bad;
    bad.feed("HTTP/1.1 400");
    BOOST_TEST(!bad.next().has_value());
}

BOOST_AUTO_TEST_CASE(strings_are_cut_to_their_fields) {
    auto m = ping();
    m._header._ip = std::string(60, '9');
    auto back = redis_bus_decode(redis_bus_encode(m));
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->_header._ip == std::string(45, '9'));
}

BOOST_AUTO_TEST_CASE(slot_bitmaps_name_slots_by_bit) {
    redis_bus_slot_bitmap s{};
    redis_bus_set_slot(s, 9, true);
    BOOST_TEST(s[1] == 0x02U);
    BOOST_TEST(redis_bus_slot_owned(s, 9));
    BOOST_TEST(!redis_bus_slot_owned(s, 8));
    BOOST_TEST(!redis_bus_slot_owned(s, 16384));
    redis_bus_set_slot(s, 9, false);
    BOOST_TEST(s[1] == 0U);
    redis_bus_set_slot(s, 20000, true);  // ignored
    BOOST_TEST(std::all_of(s.begin(), s.end(), [](auto b) { return b == 0; }));
}

BOOST_AUTO_TEST_CASE(node_ids_are_forty_lowercase_hex) {
    BOOST_TEST(redis_bus_id_valid(redis_bus_id(k_sender)));
    BOOST_TEST(!redis_bus_id_valid(redis_bus_id("abc")));  // zero-padded
    BOOST_TEST(redis_bus_id_text(redis_bus_node_id{}).empty());
    BOOST_TEST(redis_bus_id_text(redis_bus_id(k_sender)) == k_sender);
}

BOOST_AUTO_TEST_CASE(only_pinned_versions_can_be_joined) {
    auto peer = [](std::string_view info, std::string_view host = "10.0.0.1") {
        return redis_detect_peer(info, host, false);
    };
    for (const auto* v : {"7.2.17", "7.4.6", "8.0.3", "8.2.1", "8.4.0"}) {
        auto d = redis_bus_dialect_for(peer("redis_version:" + std::string(v) + "\n"));
        BOOST_TEST_CONTEXT(v) {
            BOOST_REQUIRE(d.has_value());
            BOOST_TEST((d->_flavour == redis_bus_flavour::redis));
        }
    }
    auto r8 = redis_bus_dialect_for(peer("redis_version:8.0.0\nserver_name:redis\n"));
    BOOST_REQUIRE(r8.has_value());
    BOOST_TEST(r8->reads_internal_secret());
    BOOST_TEST(!r8->reads_client_addresses());
    for (const auto* v : {"7.2.11", "8.0.6", "8.1.4", "9.0.1"}) {
        auto d = redis_bus_dialect_for(peer(
            "redis_version:7.2.4\nserver_name:valkey\nvalkey_version:" + std::string(v) + "\n"));
        BOOST_TEST_CONTEXT(v) {
            BOOST_REQUIRE(d.has_value());
            BOOST_TEST((d->_flavour == redis_bus_flavour::valkey));
        }
    }
    auto v9 = redis_bus_dialect_for(peer("server_name:valkey\nvalkey_version:9.0.0\n"));
    BOOST_REQUIRE(v9.has_value());
    BOOST_TEST(v9->reads_client_addresses());
    BOOST_TEST(!v9->reads_internal_secret());

    auto refused = [&](std::string_view info, std::string_view host, std::string_view says) {
        auto d = redis_bus_dialect_for(peer(info, host));
        BOOST_TEST_CONTEXT(info) {
            BOOST_REQUIRE(!d.has_value());
            BOOST_TEST(d.error().find(says) != std::string::npos, d.error());
        }
    };
    refused("redis_version:7.0.15\n", "h", "supported: 7.2, 7.4, 8.0, 8.2, 8.4");
    refused("redis_version:8.6.0\n", "h", "not a supported cluster bus version");
    refused("redis_version:6.2.14\n", "h", "not a supported");
    refused("server_name:valkey\nvalkey_version:9.1.0\n", "h", "supported: 7.2, 8.0, 8.1, 9.0");
    refused("server_name:kythira\nkythira_version:1.0\n", "h", "only Redis and Valkey");
    refused("redis_version:x\n", "h", "no readable version");
    refused("redis_version:7.2.4\n", "kyt.abc.cache.amazonaws.com",
            "managed services do not admit outside cluster members");
}
