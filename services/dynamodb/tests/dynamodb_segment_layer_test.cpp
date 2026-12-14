// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// DynamoDB's segment layer (.kiro/specs/dynamodb-independent-layers/
// task 6, Requirement 7), in process: three data nodes without the
// `segments` role keep their change logs in volumes on four segment nodes
// (`KYTHIRA_DYNAMODB_ROLES=segments`), one volume each on distinct segment
// nodes, the fourth a spare.
//
// - Each data node opens the volume the settings place for it, and the
//   catalog records it.
// - DynamoDB Streams reads every acknowledged write back from the volumes.
// - Losing one segment node: writes go on through the other two replicas
//   (the lost one's node hands over any group it led), the catalog leader
//   moves that volume to the spare at the next epoch, and the node it
//   belongs to reports itself unhealthy until it restarts into it. Every
//   acknowledged write is still in the stream.
//
// - Moving the change log in place (task 7): `store-move` takes a data
//   node's change log from its volume to its own directory and back onto a
//   volume on another segment node, under writes, without replacing the
//   replica; each move is a new epoch in the catalog and nothing a client
//   was told is lost. The volume a move switched to is the one watched:
//   losing its segment node makes the node shed its leadership as above.
//
// Restarting into the new volume (the open stream fetched from a peer) is
// dynamodb_change_log_test's `a_replaced_volume_gets_the_open_stream_back_
// from_a_peer`, since the memory engine these nodes run keeps nothing
// across a restart.

#define BOOST_TEST_MODULE dynamodb_segment_layer_test

#include "dynamodb_cluster_fixture.hpp"
#include "run_cluster.hpp"
#include "test_ports.hpp"

#include <kythira/dynamodb/migration.hpp>
#include <kythira/dynamodb/segment_node.hpp>

#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/json.hpp>
#include <boost/test/unit_test.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

// The default (Folly) backend needs folly::Init before the first Raft
// timer asks for folly's Timekeeper singleton.
#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("dynamodb_segment_layer_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

namespace {

namespace ddb = kythira::dynamodb;
namespace json = boost::json;
namespace http = boost::beast::http;
using dynamodb_cluster_test::cluster;

constexpr std::string_view k_forward_secret = "0123456789abcdef-cluster-test";
constexpr int k_segment_nodes = 4;

/// A directory removed when the test ends.
struct temp_dir {
    std::filesystem::path path;
    explicit temp_dir(const std::string& stem)
        : path(std::filesystem::temp_directory_path() /
               (stem + "-" + std::to_string(::getpid()) + "-" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directories(path);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

/// `GET /` on a node's listener: status and body.
auto health(std::uint16_t port) -> std::pair<unsigned, std::string> {
    boost::asio::io_context ioc;
    boost::beast::tcp_stream s(ioc);
    s.expires_after(std::chrono::seconds(10));
    s.connect({boost::asio::ip::make_address("127.0.0.1"), port});
    http::request<http::string_body> req{http::verb::get, "/", 11};
    req.set(http::field::host, "127.0.0.1");
    http::write(s, req);
    boost::beast::flat_buffer buf;
    http::response<http::string_body> res;
    http::read(s, buf, res);
    return {static_cast<unsigned>(res.result_int()), res.body()};
}

/// Every record of `table`'s stream, read through node `i` from each
/// shard's start.
auto stream_keys(cluster& c, int i, const std::string& table) -> std::multiset<std::string> {
    std::multiset<std::string> out;
    const auto d = c.call_until_served(i, "DescribeTable", R"({"TableName":")" + table + R"("})");
    BOOST_REQUIRE(d.status == 200U);
    const std::string arn(d.body.at("Table").at("LatestStreamArn").as_string());
    const auto s = c.call_until_served(i, "DescribeStream", R"({"StreamArn":")" + arn + R"("})",
                                       "DynamoDBStreams_20120810");
    BOOST_REQUIRE_MESSAGE(s.status == 200U, s.type() + ": " + s.message());
    for (const auto& shard : s.body.at("StreamDescription").at("Shards").as_array()) {
        const std::string id(shard.at("ShardId").as_string());
        const auto it = c.call_until_served(i, "GetShardIterator",
                                            R"({"StreamArn":")" + arn + R"(","ShardId":")" + id +
                                                R"(","ShardIteratorType":"TRIM_HORIZON"})",
                                            "DynamoDBStreams_20120810");
        BOOST_REQUIRE_MESSAGE(it.status == 200U, it.type() + ": " + it.message());
        std::string iterator(it.body.at("ShardIterator").as_string());
        for (int page = 0; page < 50 && !iterator.empty(); ++page) {
            const auto r =
                c.call_until_served(i, "GetRecords", R"({"ShardIterator":")" + iterator + R"("})",
                                    "DynamoDBStreams_20120810");
            BOOST_REQUIRE_MESSAGE(r.status == 200U, r.type() + ": " + r.message());
            const auto& records = r.body.at("Records").as_array();
            for (const auto& rec : records) {
                out.insert(std::string(rec.at("dynamodb").at("Keys").at("pk").at("S").as_string()));
            }
            const auto* next = r.body.if_contains("NextShardIterator");
            if (records.empty() || next == nullptr || !next->is_string()) {
                break;
            }
            iterator = std::string(next->as_string());
        }
    }
    return out;
}

/// Four segment nodes, 11 to 14, on free ports.
struct segment_layer {
    temp_dir root{"kythira-ddb-segments"};
    std::array<std::uint16_t, k_segment_nodes> ports{};
    std::string list;
    std::array<std::unique_ptr<ddb::segment_node>, k_segment_nodes> segments{};

    segment_layer() {
        for (int s = 0; s < k_segment_nodes; ++s) {
            ports.at(s) = kythira::testing::free_port();
            list += (s == 0 ? "" : ",") + std::to_string(11 + s) +
                    "=127.0.0.1:" + std::to_string(ports.at(s));
        }
        for (int s = 0; s < k_segment_nodes; ++s) {
            start(s);
        }
    }

    /// Starts segment node `11 + s` on its port and data directory: the
    /// first time, or again after `stop(s)`.
    void start(int s) {
        const auto id = std::to_string(11 + s);
        segments.at(s) = std::make_unique<ddb::segment_node>(cluster::parse({
            {"KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT", "1"},
            {"KYTHIRA_DYNAMODB_BIND", "127.0.0.1"},
            {"KYTHIRA_DYNAMODB_PORT", std::to_string(ports.at(s))},
            {"KYTHIRA_DYNAMODB_STATIC_KEYS",
             "AKIDADMIN:" + std::string(dynamodb_cluster_test::k_secret) +
                 ":111122223333:admin:admin"},
            {"KYTHIRA_DYNAMODB_ROLES", "segments"},
            {"KYTHIRA_DYNAMODB_NODE_ID", id},
            {"KYTHIRA_DYNAMODB_SEGMENT_NODES", list},
            {"KYTHIRA_DYNAMODB_FORWARD_SECRET", std::string(k_forward_secret)},
            {"KYTHIRA_DYNAMODB_DATA_DIR", (root.path / ("seg-" + id)).string()},
        }));
        segments.at(s)->start();
    }

    void stop(int s) {
        segments.at(s)->stop();
        segments.at(s).reset();
    }
};

/// Creates `orders` with a stream through node 0 and waits for ACTIVE.
void create_orders(cluster& c) {
    auto created = c.call_until_served(
        0, "CreateTable",
        R"({"TableName":"orders","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
        R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"BillingMode":"PAY_PER_REQUEST",)"
        R"("StreamSpecification":{"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"}})");
    BOOST_REQUIRE_MESSAGE(created.status == 200U, created.type() + ": " + created.message());
    for (int tries = 0; tries < 300; ++tries) {
        const auto d = c.call_until_served(0, "DescribeTable", R"({"TableName":"orders"})");
        if (d.status == 200U && d.body.at("Table").at("TableStatus").as_string() == "ACTIVE") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

/// A migration admin call to the data node on `port`: status and body.
auto admin(std::uint16_t port, std::string_view op, const std::string& body)
    -> std::pair<unsigned, std::string> {
    const ddb::forward_client client(
        ddb::forward_client_config{.secret = std::string(k_forward_secret),
                                   .tls = false,
                                   .ca_path = {},
                                   .timeout = std::chrono::milliseconds{20000}},
        {});
    const auto r = client.post(ddb::forward_peer{"127.0.0.1", port},
                               std::string(ddb::migration::k_admin_prefix) + std::string(op), body);
    return {r.answered ? r.status : 0U, r.body};
}

/// Polls `store-move/status` on `port` until the move is no longer running.
auto wait_moved(std::uint16_t port) -> json::object {
    for (int tries = 0; tries < 600; ++tries) {
        const auto [status, body] = admin(port, "store-move/status", "{}");
        if (status == 200U) {
            auto v = json::parse(body).as_object();
            if (v.at("state").as_string() != "running") {
                return v;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    BOOST_FAIL("the store move did not finish");
    return {};
}

}  // namespace

BOOST_AUTO_TEST_CASE(change_logs_live_on_segment_nodes_and_a_lost_one_is_replaced) {
    segment_layer layer;
    auto& segments = layer.segments;
    const auto& list = layer.list;
    // A segment node answers health and nothing else.
    const auto h = health(layer.ports.at(0));
    BOOST_TEST(h.first == 200U);
    BOOST_TEST(h.second.find("segment node 11") != std::string::npos);

    cluster c(false, {{"KYTHIRA_DYNAMODB_ROLES", "gateway,front_end,data"},
                      {"KYTHIRA_DYNAMODB_SEGMENT_NODES", list},
                      {"KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS", "1500"}});
    // The settings place voter n's volume on segment node 10 + n: distinct
    // nodes, lowest ids first when no room is known; 14 is the spare.
    for (int i = 0; i < dynamodb_cluster_test::k_nodes; ++i) {
        const auto id = std::to_string(i + 1);
        BOOST_TEST_INFO("data node " << id);
        BOOST_TEST(c.wait_for_log(i, "change log on volume dynamodb-" + id + " epoch 1",
                                  std::chrono::seconds(60)));
    }
    for (int s = 0; s < 3; ++s) {
        const auto held = segments.at(s)->volumes();
        BOOST_REQUIRE_EQUAL(held.size(), 1U);
        BOOST_TEST(held.front().first == "dynamodb-" + std::to_string(s + 1));
    }
    BOOST_TEST(segments.at(3)->volumes().empty());
    // Each node publishes the volume it opened.
    for (int i = 0; i < dynamodb_cluster_test::k_nodes; ++i) {
        BOOST_TEST(c.wait_for_log(i, "published this node's change log volume record at epoch 1",
                                  std::chrono::seconds(60)));
    }

    create_orders(c);
    std::multiset<std::string> acked;
    const auto put = [&c, &acked](int via, const std::string& pk) {
        const auto r = c.call_until_served(
            via, "PutItem",
            R"({"TableName":"orders","Item":{"pk":{"S":")" + pk + R"("},"v":{"N":"1"}}})");
        BOOST_TEST_INFO("put " << pk << ": " << r.type() << " " << r.message());
        BOOST_TEST(r.status == 200U);
        if (r.status == 200U) {
            acked.insert(pk);
        }
    };
    for (int n = 0; n < 10; ++n) {
        put(n % 3, "before-" + std::to_string(n));
    }
    BOOST_TEST((stream_keys(c, 0, "orders") == acked));

    // Segment node 13, voter 3's volume, is lost.
    segments.at(2)->stop();
    segments.at(2).reset();
    for (int n = 0; n < 10; ++n) {
        put(n % 2, "after-" + std::to_string(n));
    }
    // The catalog leader moves the volume to the spare at epoch 2, and
    // voter 3 says so until it restarts into it.
    BOOST_TEST(c.wait_for_log(2, "moved to segment node 14 at epoch 2", std::chrono::seconds(60)));
    const auto sick = health(c.gateway_ports.at(2));
    BOOST_TEST(sick.first == 503U);
    BOOST_TEST(sick.second.find("dynamodb-3 moved to segment node 14") != std::string::npos);
    // The other two stay healthy, and every acknowledged write is still in
    // the stream.
    BOOST_TEST(health(c.gateway_ports.at(0)).first == 200U);
    BOOST_TEST(health(c.gateway_ports.at(1)).first == 200U);
    BOOST_TEST((stream_keys(c, 0, "orders") == acked));
    BOOST_TEST(acked.size() == 20U);
}

BOOST_AUTO_TEST_CASE(the_change_log_moves_to_local_and_back_in_place) {
    segment_layer layer;
    cluster c(false, {{"KYTHIRA_DYNAMODB_ROLES", "gateway,front_end,data"},
                      {"KYTHIRA_DYNAMODB_SEGMENT_NODES", layer.list}});
    for (int i = 0; i < dynamodb_cluster_test::k_nodes; ++i) {
        const auto id = std::to_string(i + 1);
        BOOST_TEST_INFO("data node " << id);
        BOOST_TEST(c.wait_for_log(i, "change log on volume dynamodb-" + id + " epoch 1",
                                  std::chrono::seconds(60)));
        BOOST_TEST(c.wait_for_log(i, "published this node's change log volume record at epoch 1",
                                  std::chrono::seconds(60)));
    }
    create_orders(c);
    std::multiset<std::string> acked;
    const auto put = [&c, &acked](int via, const std::string& pk) {
        const auto r = c.call_until_served(
            via, "PutItem",
            R"({"TableName":"orders","Item":{"pk":{"S":")" + pk + R"("},"v":{"N":"1"}}})");
        BOOST_TEST_INFO("put " << pk << ": " << r.type() << " " << r.message());
        BOOST_TEST(r.status == 200U);
        if (r.status == 200U) {
            acked.insert(pk);
        }
    };
    for (int n = 0; n < 10; ++n) {
        put(n % 3, "before-" + std::to_string(n));
    }
    const auto port = c.gateway_ports.at(0);

    // Requests the route refuses.
    BOOST_TEST(admin(port, "store-move", R"({"to":"elsewhere"})").first == 400U);
    BOOST_TEST(admin(port, "store-move", R"({"to":"volume","segment_node":"99"})").first == 400U);
    BOOST_TEST(admin(port, "store-move", R"({"to":"volume","segment_node":"11"})").first == 409U);
    BOOST_TEST(admin(port, "store-move/status", "{}").second == R"({"state":"none"})");

    // Off the volume onto the node's own directory, under writes.
    BOOST_TEST(admin(port, "store-move", R"({"to":"local"})").first == 202U);
    for (int n = 0; n < 10; ++n) {
        put(n % 3, "during-local-" + std::to_string(n));
    }
    const auto to_local = wait_moved(port);
    BOOST_TEST_INFO(json::serialize(to_local));
    BOOST_TEST(to_local.at("state").as_string() == "done");
    BOOST_TEST(to_local.at("to").as_string() == "@local");
    BOOST_TEST(to_local.at("epoch").to_number<std::uint64_t>() == 2U);
    BOOST_TEST(to_local.at("published").as_bool());
    BOOST_TEST(
        c.wait_for_log(0, "change log moved to @local at epoch 2", std::chrono::seconds(10)));
    BOOST_TEST(admin(port, "store-move", R"({"to":"local"})").first == 409U);
    for (int n = 0; n < 10; ++n) {
        put(n % 3, "local-" + std::to_string(n));
    }
    BOOST_TEST((stream_keys(c, 0, "orders") == acked));

    // Back onto a volume, on the spare segment node this time, which does
    // not answer for longer than the ten seconds a move once waited for its
    // target: under rootless Podman a segment node's name can take that
    // long to resolve (an aardvark-dns stall, main run 48431705151). The
    // move waits it out instead of refusing.
    layer.stop(3);
    BOOST_TEST(admin(port, "store-move", R"({"to":"volume","segment_node":"14"})").first == 202U);
    for (int n = 0; n < 10; ++n) {
        put(n % 3, "during-volume-" + std::to_string(n));
    }
    std::this_thread::sleep_for(std::chrono::seconds(12));
    BOOST_TEST(admin(port, "store-move/status", "{}").second == R"({"state":"running"})");
    layer.start(3);
    const auto to_volume = wait_moved(port);
    BOOST_TEST_INFO(json::serialize(to_volume));
    BOOST_TEST(to_volume.at("state").as_string() == "done");
    BOOST_TEST(to_volume.at("to").as_string() == "14");
    BOOST_TEST(to_volume.at("epoch").to_number<std::uint64_t>() == 3U);
    BOOST_TEST(to_volume.at("published").as_bool());
    const auto held = layer.segments.at(3)->volumes();
    BOOST_REQUIRE_EQUAL(held.size(), 1U);
    BOOST_TEST(held.front().first == "dynamodb-1");
    BOOST_TEST(held.front().second == 3U);
    for (int n = 0; n < 10; ++n) {
        put(n % 3, "after-" + std::to_string(n));
    }
    BOOST_TEST((stream_keys(c, 0, "orders") == acked));
    BOOST_TEST(acked.size() == 50U);
    // The keeper sees its own move, not a move away: the node stays healthy.
    std::this_thread::sleep_for(std::chrono::milliseconds(2500));
    const auto h = health(port);
    BOOST_TEST_INFO(h.second);
    BOOST_TEST(h.first == 200U);

    // The volume the move switched to is the one watched: losing its
    // segment node marks node 1 unhealthy, and it hands over any group it
    // leads, so writes go on through the other two replicas.
    layer.stop(3);
    for (int n = 0; n < 10; ++n) {
        put(1 + (n % 2), "lost-" + std::to_string(n));
    }
    bool unhealthy = false;
    std::string why;
    for (int tries = 0; tries < 100 && !unhealthy; ++tries) {
        const auto sick = health(port);
        why = sick.second;
        unhealthy =
            sick.first == 503U && why.find("dynamodb-1 is unreachable") != std::string::npos;
        if (!unhealthy) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    BOOST_TEST_INFO(why);
    BOOST_TEST(unhealthy);
    BOOST_TEST(acked.size() == 60U);
}
