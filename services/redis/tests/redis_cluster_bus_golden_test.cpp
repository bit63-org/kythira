// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_cluster_bus_golden_test.cpp
/// @brief The cluster bus codec against traffic captured between real nodes
///        of every pinned Redis and Valkey version
///        (.kiro/specs/redis-migration-tooling/ task 12; Requirements 15.1,
///        15.7).
///
/// `golden/cluster_bus/<server>/frames.bin` holds frames recorded on the
/// bus of a six-node cluster of that server (capture_cluster_bus.py), and
/// `nodes.txt` its node ids. For every frame:
///
/// - it decodes in the server's dialect, with the header's version 1;
/// - the sender is one of the cluster's nodes, and so is every node a
///   gossip entry, `FAIL` or `UPDATE` names;
/// - the hostname and human nodename extensions say `node-<n>` and
///   `human-<n>`, the names the capture configured;
/// - extension id 4 decodes as Redis 8's internal secret or Valkey 9's
///   client IPv4 by flavour, and as an unknown extension where the
///   flavour has no such id;
/// - the frame re-encodes to exactly the bytes the server sent.
///
/// Across each server's frames every message type the capture drives
/// appears (MODULE needs a module and is not captured; UPDATE depends on
/// timing and is checked where present).

#define BOOST_TEST_MODULE redis_cluster_bus_golden_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_cluster_bus.hpp>

#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef KYTHIRA_REDIS_BUS_GOLDEN_DIR
#error "KYTHIRA_REDIS_BUS_GOLDEN_DIR must name services/redis/tests/golden/cluster_bus"
#endif

namespace {

using namespace kythira;

struct server_case {
    std::string _name;
    redis_bus_dialect _dialect;
};

auto servers() -> std::vector<server_case> {
    return {
        {"redis-7.2", {redis_bus_flavour::redis, 7, 2}},
        {"redis-7.4", {redis_bus_flavour::redis, 7, 4}},
        {"redis-8.0", {redis_bus_flavour::redis, 8, 0}},
        {"redis-8.2", {redis_bus_flavour::redis, 8, 2}},
        {"redis-8.4", {redis_bus_flavour::redis, 8, 4}},
        {"valkey-7.2", {redis_bus_flavour::valkey, 7, 2}},
        {"valkey-8.0", {redis_bus_flavour::valkey, 8, 0}},
        {"valkey-8.1", {redis_bus_flavour::valkey, 8, 1}},
        {"valkey-9.0", {redis_bus_flavour::valkey, 9, 0}},
    };
}

auto read_file(const std::filesystem::path& p) -> std::string {
    std::ifstream in(p, std::ios::binary);
    BOOST_REQUIRE_MESSAGE(in, "cannot open " << p);
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

auto frames_of(const std::string& data) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::string_view rest = data;
    while (!rest.empty()) {
        auto n = redis_bus_frame_length(rest);
        BOOST_REQUIRE(n.has_value());
        BOOST_REQUIRE(n->has_value());
        BOOST_REQUIRE_LE(**n, rest.size());
        out.emplace_back(rest.substr(0, **n));
        rest.remove_prefix(**n);
    }
    return out;
}

auto node_ids(const std::filesystem::path& dir) -> std::set<std::string> {
    std::set<std::string> out;
    std::istringstream in(read_file(dir / "nodes.txt"));
    std::string id;
    std::string port;
    std::string role;
    while (in >> id >> port >> role) {
        out.insert(id);
    }
    return out;
}

/// Where two byte strings first differ, for a readable failure.
auto first_difference(const std::string& a, const std::string& b) -> std::string {
    const auto n = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < n; ++i) {
        if (a[i] != b[i]) {
            return "byte " + std::to_string(i);
        }
    }
    return a.size() == b.size()
               ? "none"
               : "length " + std::to_string(a.size()) + " vs " + std::to_string(b.size());
}

auto names_a_node(const std::string& text, std::string_view prefix) -> bool {
    if (!text.starts_with(prefix) || text.size() == prefix.size()) {
        return false;
    }
    const auto n = text.substr(prefix.size());
    return n.size() == 1 && n[0] >= '0' && n[0] <= '5';
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_captured_frame_decodes_and_reencodes_exactly) {
    for (const auto& server : servers()) {
        BOOST_TEST_CONTEXT(server._name) {
            const auto dir = std::filesystem::path(KYTHIRA_REDIS_BUS_GOLDEN_DIR) / server._name;
            const auto ids = node_ids(dir);
            BOOST_REQUIRE_EQUAL(ids.size(), 6U);
            const auto frames = frames_of(read_file(dir / "frames.bin"));
            BOOST_REQUIRE_GE(frames.size(), 20U);
            std::set<std::uint16_t> types;
            std::set<std::uint16_t> light_types;
            std::set<std::uint16_t> ext_ids;
            bool saw_replica = false;
            bool saw_gossip = false;
            for (std::size_t i = 0; i < frames.size(); ++i) {
                BOOST_TEST_CONTEXT("frame " << i) {
                    auto m = redis_bus_decode(frames[i], server._dialect);
                    BOOST_REQUIRE_MESSAGE(m.has_value(), (m ? "" : m.error()._what));
                    BOOST_TEST(m->_header._version == redis_bus_protocol_version);
                    const auto again = redis_bus_encode(*m);
                    BOOST_TEST(again == frames[i],
                               "re-encoded differs at " << first_difference(again, frames[i]));
                    if (m->_light) {
                        light_types.insert(m->_type);
                        continue;
                    }
                    types.insert(m->_type);
                    BOOST_TEST(ids.contains(redis_bus_id_text(m->_header._sender)));
                    const auto primary = redis_bus_id_text(m->_header._replica_of);
                    if ((m->_header._flags & redis_bus_node_flag::replica) != 0) {
                        saw_replica = true;
                        BOOST_TEST(ids.contains(primary));
                    } else {
                        BOOST_TEST(primary.empty());
                    }
                    BOOST_TEST(m->_header._ip == "127.0.0.1");
                    BOOST_TEST(m->_header._port >= 7000);
                    BOOST_TEST(m->_header._port <= 7005);
                    BOOST_TEST(m->_header._bus_port == m->_header._port + 20000);
                    if (const auto* p = std::get_if<redis_bus_ping>(&m->_payload)) {
                        for (const auto& g : p->_gossip) {
                            saw_gossip = true;
                            BOOST_TEST(ids.contains(redis_bus_id_text(g._node)));
                            BOOST_TEST(g._bus_port == g._port + 20000);
                        }
                        for (const auto& e : p->_extensions) {
                            std::visit(
                                [&](const auto& x) {
                                    using T = std::decay_t<decltype(x)>;
                                    if constexpr (std::is_same_v<T, redis_bus_ext_hostname>) {
                                        ext_ids.insert(0);
                                        BOOST_TEST(names_a_node(x._name, "node-"));
                                    } else if constexpr (std::is_same_v<
                                                             T, redis_bus_ext_human_nodename>) {
                                        ext_ids.insert(1);
                                        BOOST_TEST(names_a_node(x._name, "human-"));
                                    } else if constexpr (std::is_same_v<
                                                             T, redis_bus_ext_forgotten_node>) {
                                        ext_ids.insert(2);
                                        BOOST_TEST(ids.contains(redis_bus_id_text(x._node)));
                                        BOOST_TEST(x._ttl_seconds <= 60U);
                                    } else if constexpr (std::is_same_v<T,
                                                                        redis_bus_ext_shard_id>) {
                                        ext_ids.insert(3);
                                        BOOST_TEST(redis_bus_id_valid(x._shard));
                                    } else if constexpr (std::is_same_v<
                                                             T, redis_bus_ext_internal_secret>) {
                                        ext_ids.insert(4);
                                    } else if constexpr (std::is_same_v<T,
                                                                        redis_bus_ext_client_ip>) {
                                        ext_ids.insert(x._v6 ? 5 : 4);
                                        BOOST_TEST(x._ip == (x._v6 ? "::1" : "127.0.0.1"));
                                    } else if constexpr (std::is_same_v<
                                                             T, redis_bus_ext_client_port>) {
                                        ext_ids.insert(x._tls ? 7 : 6);
                                        BOOST_TEST(x._port ==
                                                   m->_header._port + (x._tls ? 100 : 0));
                                    } else {
                                        BOOST_ERROR("unknown extension " << x._type);
                                    }
                                },
                                e);
                        }
                    } else if (const auto* f = std::get_if<redis_bus_fail>(&m->_payload)) {
                        BOOST_TEST(ids.contains(redis_bus_id_text(f->_node)));
                    } else if (const auto* u = std::get_if<redis_bus_update>(&m->_payload)) {
                        BOOST_TEST(ids.contains(redis_bus_id_text(u->_node)));
                        BOOST_TEST(u->_config_epoch > 0U);
                    } else if (const auto* pub = std::get_if<redis_bus_publish>(&m->_payload)) {
                        BOOST_TEST(pub->_message == "hello");
                    }
                    BOOST_TEST(!std::holds_alternative<redis_bus_unknown>(m->_payload));
                }
            }
            BOOST_TEST(saw_replica);
            BOOST_TEST(saw_gossip);
            for (auto t : {redis_bus_type::ping, redis_bus_type::pong, redis_bus_type::meet,
                           redis_bus_type::fail, redis_bus_type::failover_auth_request,
                           redis_bus_type::failover_auth_ack, redis_bus_type::mfstart}) {
                BOOST_TEST(types.contains(static_cast<std::uint16_t>(t)),
                           "type " << static_cast<int>(t));
            }
            // Valkey 8.0+ sends pub/sub to its own kind in the light header.
            const bool light = server._dialect._flavour == redis_bus_flavour::valkey &&
                               server._dialect.at_least(8, 0);
            auto& pubsub = light ? light_types : types;
            BOOST_TEST(pubsub.contains(static_cast<std::uint16_t>(redis_bus_type::publish)));
            BOOST_TEST(pubsub.contains(static_cast<std::uint16_t>(redis_bus_type::publishshard)));
            for (std::uint16_t id : {0, 1, 3}) {
                BOOST_TEST(ext_ids.contains(id), "extension " << id);
            }
            if (server._dialect.reads_internal_secret()) {
                BOOST_TEST(ext_ids.contains(4));
            }
            if (server._dialect.reads_client_addresses()) {
                for (std::uint16_t id : {4, 5, 6, 7}) {
                    BOOST_TEST(ext_ids.contains(id), "extension " << id);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(flavour_specific_ids_are_unknown_in_the_other_dialect) {
    // A Redis 8 internal secret read as Valkey 9 is a client IPv4 with no NUL
    // only if its bytes happen to lack one: a real secret is 40 hex characters,
    // so the Valkey reading refuses it, and a Valkey 7.2 reading skips it.
    const auto dir = std::filesystem::path(KYTHIRA_REDIS_BUS_GOLDEN_DIR) / "redis-8.4";
    std::size_t checked = 0;
    for (const auto& f : frames_of(read_file(dir / "frames.bin"))) {
        auto m = redis_bus_decode(f, {redis_bus_flavour::redis, 7, 4});
        BOOST_REQUIRE(m.has_value());
        const auto* p = std::get_if<redis_bus_ping>(&m->_payload);
        if (p == nullptr || p->_extensions.empty()) {
            continue;
        }
        bool unknown4 = false;
        for (const auto& e : p->_extensions) {
            if (const auto* u = std::get_if<redis_bus_ext_unknown>(&e)) {
                unknown4 = unknown4 || u->_type == 4;
            }
        }
        BOOST_TEST(unknown4);
        BOOST_TEST(redis_bus_encode(*m) == f);
        BOOST_TEST(redis_bus_decode(f, {redis_bus_flavour::valkey, 7, 2}).has_value());
        BOOST_TEST(!redis_bus_decode(f, {redis_bus_flavour::valkey, 9, 0}).has_value());
        ++checked;
    }
    BOOST_TEST(checked > 0U);
}
