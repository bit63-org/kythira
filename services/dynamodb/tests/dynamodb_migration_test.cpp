// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// DynamoDB's live migration operations
// (.kiro/specs/dynamodb-independent-layers/ task 7, Requirements 11.1 and
// 11.2), each on its own:
//
// - a node without the data role refuses to start while it holds replicas,
//   and after a release (or told to discard them) deletes them and records
//   that it left its groups;
// - a joining node's split id range is unassigned until it claims one, and
//   a range once taken is the node's for good;
// - the evacuation views merge into the cluster's, and only a finished
//   evacuation of a node releases it;
// - in process, four run_cluster() nodes on the memory engine: three
//   founding voters and a data node outside them. Evacuating voter 1 moves
//   every replica it holds to node 4 under writes; node 4 claims the first
//   range above the founders'; node 1 is released, leaves, and comes back
//   as a joining data node; evacuating node 4 moves the replicas back. No
//   acknowledged write is lost either way.
//
// The migration paths under a Streams and transaction workload, both ways
// at every layer, are task 8's.

#define BOOST_TEST_MODULE dynamodb_migration_test

#include "dynamodb_cluster_fixture.hpp"
#include "group_ids.hpp"
#include "run_cluster.hpp"
#include "test_ports.hpp"

#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/migration.hpp>

#include <raft/replica_migration_wire.hpp>

#include <boost/json.hpp>
#include <boost/test/unit_test.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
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
        char* argv_data[] = {const_cast<char*>("dynamodb_migration_test"), nullptr};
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
namespace wire = kythira::replica_migration;
using dynamodb_cluster_test::answer;
using dynamodb_cluster_test::cluster;
using dynamodb_cluster_test::watchdog;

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

auto config_in(const std::filesystem::path& dir, const std::string& roles, bool discard = false)
    -> ddb::gateway_config {
    std::map<std::string, std::string> vars{
        {"KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT", "1"},
        {"KYTHIRA_DYNAMODB_STATIC_KEYS", "AKIDADMIN:secretsecret:111122223333:admin:admin"},
        {"KYTHIRA_DYNAMODB_DATA_DIR", dir.string()},
        {"KYTHIRA_DYNAMODB_ROLES", roles},
        {"KYTHIRA_DYNAMODB_FORWARD_SECRET", "0123456789abcdef-migration"},
        {"KYTHIRA_DYNAMODB_DATA_NODES", "127.0.0.1:1"},
        {"KYTHIRA_DYNAMODB_FRONT_ENDS", "2"},
    };
    if (roles == "gateway") {
        vars.erase("KYTHIRA_DYNAMODB_DATA_NODES");
        vars.erase("KYTHIRA_DYNAMODB_FRONT_ENDS");
        vars["KYTHIRA_DYNAMODB_FRONT_END_NODES"] = "127.0.0.1:2";
    }
    if (roles.find("data") != std::string::npos) {
        vars.erase("KYTHIRA_DYNAMODB_DATA_NODES");
        vars.erase("KYTHIRA_DYNAMODB_FRONT_ENDS");
        vars["KYTHIRA_DYNAMODB_NODE_ID"] = "1";
        vars["KYTHIRA_DYNAMODB_PEERS"] = "1=http://127.0.0.1:7000";
    }
    if (discard) {
        vars["KYTHIRA_DYNAMODB_DISCARD_REPLICAS"] = "1";
    }
    return cluster::parse(vars);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_node_without_the_data_role_refuses_to_abandon_replicas) {
    namespace m = ddb::migration;
    const temp_dir dir("kythira-ddb-held");
    const auto& d = dir.path;
    // Nothing held: it starts, and records nothing.
    BOOST_TEST(!m::check_held_replicas(config_in(d, "gateway,front_end")).has_value());
    BOOST_TEST(!std::filesystem::exists(m::left_marker(d)));

    // A RocksDB node's replicas: Raft logs per group, the engine, its layout.
    std::filesystem::create_directories(d / "raft" / "1");
    std::filesystem::create_directories(d / "raft" / "2");
    std::filesystem::create_directories(d / "raft" / "not-a-group");
    std::filesystem::create_directories(d / "engine");
    std::ofstream(d / "layout.json") << "[]\n";
    std::ofstream(d / "group-ids") << "281474976710720\n";
    BOOST_TEST(m::held_replica_dirs(d).size() == 2U);
    const auto refused = m::check_held_replicas(config_in(d, "gateway,front_end"));
    BOOST_REQUIRE(refused.has_value());
    BOOST_TEST(refused->find("holds 2 Raft replica(s)") != std::string::npos);
    BOOST_TEST(refused->find("KYTHIRA_DYNAMODB_DISCARD_REPLICAS=1") != std::string::npos);
    BOOST_TEST(std::filesystem::exists(d / "raft" / "1"));
    // A gateway alone refuses the same way.
    BOOST_TEST(m::check_held_replicas(config_in(d, "gateway")).has_value());
    // With the data role nothing is refused, and nothing is deleted.
    BOOST_TEST(!m::check_held_replicas(config_in(d, "gateway,front_end,data,segments")));
    BOOST_TEST(std::filesystem::exists(d / "raft" / "1"));
    BOOST_TEST(!m::joining(config_in(d, "gateway,front_end,data,segments")));

    // A release lets it start: the replicas go, the id range reservation
    // stays, and the node has left its groups.
    std::ofstream(m::released_marker(d)) << "released\n";
    BOOST_TEST(!m::check_held_replicas(config_in(d, "gateway,front_end")).has_value());
    BOOST_TEST(!std::filesystem::exists(d / "raft"));
    BOOST_TEST(!std::filesystem::exists(d / "engine"));
    BOOST_TEST(!std::filesystem::exists(d / "layout.json"));
    BOOST_TEST(!std::filesystem::exists(m::released_marker(d)));
    BOOST_TEST(std::filesystem::exists(d / "group-ids"));
    BOOST_TEST(std::filesystem::exists(m::left_marker(d)));
    // Back with the data role it joins, even as a founding voter.
    BOOST_TEST(m::joining(config_in(d, "gateway,front_end,data,segments")));

    // A release seen by a data node is forgotten: a later start without the
    // role refuses again.
    std::filesystem::create_directories(d / "raft" / "7");
    std::ofstream(m::released_marker(d)) << "released\n";
    BOOST_TEST(!m::check_held_replicas(config_in(d, "data,segments")));
    BOOST_TEST(!std::filesystem::exists(m::released_marker(d)));
    BOOST_TEST(m::check_held_replicas(config_in(d, "gateway,front_end")).has_value());
    // Told to discard them, it deletes them without a release.
    BOOST_TEST(!m::check_held_replicas(config_in(d, "gateway,front_end", true)).has_value());
    BOOST_TEST(m::held_replica_dirs(d).empty());

    // A memory node keeps nothing on disk, but a release still records that
    // it left its groups.
    const temp_dir mem("kythira-ddb-held-memory");
    std::ofstream(m::released_marker(mem.path)) << "released\n";
    BOOST_TEST(!m::check_held_replicas(config_in(mem.path, "gateway,front_end")).has_value());
    BOOST_TEST(std::filesystem::exists(m::left_marker(mem.path)));
}

BOOST_AUTO_TEST_CASE(a_joining_node_hands_out_no_id_until_it_claims_a_range) {
    using dynamodb_gateway::reserved_group_ids;
    const temp_dir dir("kythira-ddb-ids");
    reserved_group_ids joining(std::nullopt, dir.path / "group-ids");
    BOOST_TEST(!joining.assigned().has_value());
    BOOST_TEST(joining.allocate(4).empty());
    joining.assign(3);
    BOOST_TEST(joining.assigned().value_or(0) == 3U);
    const auto ids = joining.allocate(2);
    BOOST_REQUIRE(ids.size() == 2U);
    reserved_group_ids founder(2, std::nullopt);
    BOOST_TEST(ids.front() >= founder.last());
    BOOST_TEST(ids.front() >= joining.first());
    // Assigning the same range again is harmless; another one is a bug.
    joining.assign(3);
    BOOST_CHECK_THROW(joining.assign(4), std::logic_error);
    // After a restart the reservation resumes past what was handed out.
    reserved_group_ids again(3, dir.path / "group-ids");
    const auto more = again.allocate(1);
    BOOST_REQUIRE(more.size() == 1U);
    BOOST_TEST(more.front() > ids.back());
    // And a file from another range is refused.
    reserved_group_ids other(std::nullopt, dir.path / "group-ids");
    BOOST_CHECK_THROW(other.assign(5), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(evacuation_views_merge_and_release_only_a_finished_evacuee) {
    const auto view = [](const std::string& node, const std::string& evacuee,
                         std::vector<std::uint64_t> groups,
                         std::vector<std::pair<std::uint64_t, std::string>> led) {
        json::object o{{"node", node}, {"running", !evacuee.empty()}};
        if (!evacuee.empty()) {
            o["evacuee"] = evacuee;
        }
        json::array g;
        for (const auto id : groups) {
            g.emplace_back(id);
        }
        o["groups"] = std::move(g);
        json::array l;
        for (const auto& [id, action] : led) {
            l.push_back(json::object{{"group", id}, {"action", action}});
        }
        o["led"] = std::move(l);
        return json::serialize(o);
    };
    const auto done = [](const std::string& merged) {
        return json::parse(merged).as_object().at("done").as_bool();
    };
    // Every group led and done, every node evacuating node 1.
    const auto own = view("2", "1", {1, 2}, {{1, "done"}});
    std::vector<wire::peer_view> peers{
        {"h3:1", view("3", "1", {1, 2}, {{2, "done"}})},
        {"h1:1", view("1", "1", {1, 2}, {})},
    };
    const auto merged = wire::merge_evacuation_views(own, peers);
    BOOST_TEST(done(merged));
    BOOST_TEST(wire::released_by(merged, "1"));
    BOOST_TEST(!wire::released_by(merged, "2"));
    // A group still moving is not done.
    peers.front()._body = view("3", "1", {1, 2}, {{2, "add_replica"}});
    BOOST_TEST(!done(wire::merge_evacuation_views(own, peers)));
    // Nor a group no node reports leading (an election).
    peers.front()._body = view("3", "1", {1, 2}, {});
    BOOST_TEST(!done(wire::merge_evacuation_views(own, peers)));
    // Nor while a peer cannot be reached.
    peers.front()._body = std::nullopt;
    const auto unreachable = wire::merge_evacuation_views(own, peers);
    BOOST_TEST(!done(unreachable));
    BOOST_TEST(unreachable.find("\"unreachable\":true") != std::string::npos);
    // A leader that runs no job (it restarted) or an earlier job (it was
    // never sent this one) says nothing of this job: not done, no release.
    peers.front()._body = view("3", "", {1, 2}, {{2, "done"}});
    const auto none = wire::merge_evacuation_views(own, peers);
    BOOST_TEST(!done(none));
    BOOST_TEST(!wire::released_by(none, "1"));
    peers.front()._body = view("3", "4", {1, 2}, {{2, "done"}});
    const auto other = wire::merge_evacuation_views(own, peers);
    BOOST_TEST(!done(other));
    BOOST_TEST(!wire::released_by(other, "1"));
    // Done, but a node holding no leadership runs no job: no release.
    peers.front()._body = view("3", "1", {1, 2}, {{2, "done"}});
    peers.back()._body = view("1", "", {1, 2}, {});
    const auto idle = wire::merge_evacuation_views(own, peers);
    BOOST_TEST(done(idle));
    BOOST_TEST(!wire::released_by(idle, "1"));
    BOOST_TEST(!wire::released_by("not json", "1"));
}

namespace {

/// Four run_cluster() nodes: 1-3 found the cluster, 4 is a data node outside
/// them. Each runs on its own thread and can be stopped and started again
/// with other settings.
struct four_nodes {
    static constexpr int k_count = 4;
    static constexpr std::string_view k_forward = "0123456789abcdef-migration";

    std::array<std::uint16_t, k_count> gateway_ports{};
    std::array<std::uint16_t, k_count> raft_ports{};
    std::array<std::unique_ptr<temp_dir>, k_count> dirs{};
    std::mutex mutex;
    std::condition_variable cv;
    std::array<bool, k_count> stopping{};
    std::array<std::thread, k_count> threads{};
    std::array<std::vector<std::string>, k_count> logs{};
    std::array<std::exception_ptr, k_count> failures{};
    watchdog lifetime{"the migration test", std::chrono::seconds{900}, [this] { report(); }};

    four_nodes() {
        for (int i = 0; i < k_count; ++i) {
            gateway_ports.at(i) = kythira::testing::free_port();
            raft_ports.at(i) = kythira::testing::free_port();
            dirs.at(i) = std::make_unique<temp_dir>("kythira-ddb-migration-" + std::to_string(i));
        }
    }
    four_nodes(const four_nodes&) = delete;
    auto operator=(const four_nodes&) -> four_nodes& = delete;
    four_nodes(four_nodes&&) = delete;
    auto operator=(four_nodes&&) -> four_nodes& = delete;
    ~four_nodes() {
        for (int i = 0; i < k_count; ++i) {
            stop(i);
        }
    }

    [[nodiscard]] static auto id(int i) -> std::string { return std::to_string(i + 1); }
    [[nodiscard]] auto raft_url(int i) const -> std::string {
        return "http://127.0.0.1:" + std::to_string(raft_ports.at(i));
    }
    [[nodiscard]] auto gateway(int i) const -> std::string {
        return "127.0.0.1:" + std::to_string(gateway_ports.at(i));
    }

    /// Node `i`'s settings. Nodes 1-3 know each other; node 4 knows all
    /// four, and the founders learn it from the evacuation that names it.
    auto config_of(int i) -> ddb::gateway_config {
        const int known = i == 3 ? k_count : 3;
        std::string peers;
        std::string gateways;
        for (int j = 0; j < known; ++j) {
            peers += (j == 0 ? "" : ",") + id(j) + "=" + raft_url(j);
            if (j != i) {
                gateways += (gateways.empty() ? "" : ",") + id(j) + "=" + gateway(j);
            }
        }
        return cluster::parse({
            {"KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT", "1"},
            {"KYTHIRA_DYNAMODB_BIND", "127.0.0.1"},
            {"KYTHIRA_DYNAMODB_PORT", std::to_string(gateway_ports.at(i))},
            {"KYTHIRA_DYNAMODB_STATIC_KEYS",
             "AKIDADMIN:" + std::string(dynamodb_cluster_test::k_secret) +
                 ":111122223333:admin:admin"},
            {"KYTHIRA_DYNAMODB_NODE_ID", id(i)},
            {"KYTHIRA_DYNAMODB_PEERS", peers},
            {"KYTHIRA_DYNAMODB_VOTERS", "1,2,3"},
            {"KYTHIRA_DYNAMODB_RAFT_BIND", "127.0.0.1"},
            {"KYTHIRA_DYNAMODB_RAFT_PORT", std::to_string(raft_ports.at(i))},
            {"KYTHIRA_DYNAMODB_PEER_GATEWAYS", gateways},
            {"KYTHIRA_DYNAMODB_FORWARD_SECRET", std::string(k_forward)},
            {"KYTHIRA_DYNAMODB_DATA_DIR", dirs.at(i)->path.string()},
        });
    }

    void start(int i) {
        {
            const std::lock_guard lock(mutex);
            stopping.at(i) = false;
            logs.at(i).clear();
        }
        const auto cfg = config_of(i);
        threads.at(i) = std::thread([this, i, cfg] {
            using storage = dynamodb_gateway::memory_storage;
            try {
                dynamodb_gateway::run_cluster<storage>(
                    cfg, std::make_shared<storage::engine_type>(),
                    [](std::uint64_t) { return storage::persistence_engine_type{}; },
                    [this, i](bool, std::string_view line) {
                        {
                            const std::lock_guard lock(mutex);
                            logs.at(i).emplace_back(line);
                        }
                        cv.notify_all();
                    },
                    [this, i] {
                        std::unique_lock lock(mutex);
                        cv.wait(lock, [this, i] { return stopping.at(i); });
                    });
            } catch (...) {
                failures.at(i) = std::current_exception();
            }
        });
    }

    void stop(int i) {
        if (!threads.at(i).joinable()) {
            return;
        }
        {
            const std::lock_guard lock(mutex);
            stopping.at(i) = true;
        }
        cv.notify_all();
        const watchdog w("stopping node " + id(i), std::chrono::seconds{120}, [this] { report(); });
        threads.at(i).join();
    }

    auto wait_for_log(int i, std::string_view text, std::chrono::seconds limit) -> bool {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, limit, [&] {
            return std::any_of(logs.at(i).begin(), logs.at(i).end(), [&](const std::string& l) {
                return l.find(text) != std::string::npos;
            });
        });
    }

    void report() {
        std::unique_lock lock(mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            return;
        }
        for (int i = 0; i < k_count; ++i) {
            std::cerr << "node " << id(i) << "'s last log lines:\n";
            const auto& l = logs.at(i);
            for (std::size_t j = l.size() > 20 ? l.size() - 20 : 0; j < l.size(); ++j) {
                std::cerr << "  " << l.at(j) << "\n";
            }
        }
    }

    /// An admin call to node `i`: its status and body.
    auto admin(int i, std::string_view op, const std::string& body)
        -> std::pair<unsigned, std::string> {
        const ddb::forward_client client(
            ddb::forward_client_config{.secret = std::string(k_forward),
                                       .tls = false,
                                       .ca_path = {},
                                       .timeout = std::chrono::milliseconds{20000}},
            {});
        const auto r =
            client.post(ddb::forward_peer{"127.0.0.1", gateway_ports.at(i)},
                        std::string(ddb::migration::k_admin_prefix) + std::string(op), body);
        return {r.answered ? r.status : 0U, r.body};
    }

    /// Polls node `i`'s merged evacuation status until it is done.
    auto wait_evacuated(int i, std::chrono::seconds limit) -> std::string {
        const auto deadline = std::chrono::steady_clock::now() + limit;
        std::string last;
        while (std::chrono::steady_clock::now() < deadline) {
            const auto [status, body] = admin(i, "evacuate/status", "{}");
            last = body;
            if (status == 200U && json::parse(body).as_object().at("done").as_bool()) {
                return body;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{250});
        }
        BOOST_FAIL("the evacuation did not finish: " + last);
        return last;
    }

    /// The groups node `i` holds, from its own view.
    auto groups_of(int i) -> std::set<std::uint64_t> {
        const auto [status, body] = admin(i, "evacuate/status", R"({"scope":"node"})");
        std::set<std::uint64_t> out;
        if (status != 200U) {
            return out;
        }
        BOOST_TEST_MESSAGE("node " << id(i) << "'s view: " << body);
        const auto view = json::parse(body);
        for (const auto& g : view.as_object().at("groups").as_array()) {
            out.insert(g.to_number<std::uint64_t>());
        }
        return out;
    }

    auto call(int i, std::string_view op, const std::string& body) -> answer {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        while (true) {
            std::optional<answer> a;
            try {
                a = cluster::call_at(gateway_ports.at(i), "us-east-1", op, body);
            } catch (const std::exception&) {
            }
            if ((a && a->status < 500U) || std::chrono::steady_clock::now() > deadline) {
                return a.value_or(answer{});
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }
};

/// Writes keys through nodes 2 and 3 until stopped; the acknowledged ones.
class writer {
public:
    explicit writer(four_nodes& n, std::string prefix)
        : _thread([this, &n, prefix = std::move(prefix)] {
              for (int k = 0; !_stop.load(); ++k) {
                  const auto key = prefix + std::to_string(k);
                  try {
                      const auto a = cluster::call_at(
                          n.gateway_ports.at(1 + k % 2), "us-east-1", "PutItem",
                          R"({"TableName":"orders","Item":{"pk":{"S":")" + key + R"("}}})");
                      if (a.status == 200U) {
                          const std::lock_guard lock(_mu);
                          _acked.push_back(key);
                      }
                  } catch (const std::exception&) {
                      // Retryable: the next key goes on.
                  }
                  std::this_thread::sleep_for(std::chrono::milliseconds{20});
              }
          }) {}
    writer(const writer&) = delete;
    auto operator=(const writer&) -> writer& = delete;
    writer(writer&&) = delete;
    auto operator=(writer&&) -> writer& = delete;
    ~writer() { stop(); }

    auto stop() -> std::vector<std::string> {
        _stop.store(true);
        if (_thread.joinable()) {
            _thread.join();
        }
        const std::lock_guard lock(_mu);
        return _acked;
    }

private:
    std::atomic<bool> _stop{false};
    std::mutex _mu;
    std::vector<std::string> _acked;
    std::thread _thread;
};

/// Every key in `keys` read back (consistently) through node `i`.
void all_present(four_nodes& n, int i, const std::vector<std::string>& keys) {
    for (const auto& key : keys) {
        const auto got = n.call(
            i, "GetItem",
            R"({"TableName":"orders","ConsistentRead":true,"Key":{"pk":{"S":")" + key + R"("}}})");
        BOOST_REQUIRE_MESSAGE(got.status == 200U && got.body.contains("Item"),
                              "acknowledged write " + key + " missing through node " +
                                  four_nodes::id(i) + ": " + json::serialize(got.body));
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(evacuating_the_data_role_moves_every_replica_and_back) {
    four_nodes n;
    for (int i = 0; i < four_nodes::k_count; ++i) {
        n.start(i);
    }
    const auto created =
        n.call(0, "CreateTable",
               R"({"TableName":"orders","BillingMode":"PAY_PER_REQUEST",)"
               R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
               R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]})");
    BOOST_REQUIRE_MESSAGE(created.status == 200U || created.type() == "ResourceInUseException",
                          json::serialize(created.body));
    // Node 4 holds nothing and founded nothing, yet claims its split id
    // range through a founder's catalog: the first one above the founders'.
    BOOST_REQUIRE(n.wait_for_log(3, "claimed split id range 3", std::chrono::seconds{60}));
    BOOST_TEST(n.groups_of(3).empty());
    const auto founded = n.groups_of(0);
    BOOST_REQUIRE(founded.size() >= 2U);

    // Evacuate voter 1 to node 4, under writes, asked of voter 2.
    std::vector<std::string> acked;
    {
        writer w(n, "a");
        std::this_thread::sleep_for(std::chrono::milliseconds{500});
        const auto [status, body] =
            n.admin(1, "evacuate",
                    json::serialize(json::object{
                        {"node", "1"},
                        {"targets",
                         json::array{json::object{
                             {"id", "4"}, {"raft", n.raft_url(3)}, {"gateway", n.gateway(3)}}}}}));
        BOOST_REQUIRE_MESSAGE(status == 202U, body);
        // Not before it has finished.
        BOOST_TEST(n.admin(0, "release", "{}").first == 409U);
        n.wait_evacuated(1, std::chrono::seconds{240});
        std::this_thread::sleep_for(std::chrono::milliseconds{500});
        acked = w.stop();
    }
    BOOST_TEST(acked.size() > 10U);
    // Node 4 holds every group voter 1 held.
    BOOST_TEST(n.groups_of(3) == n.groups_of(1));
    // Only the evacuee releases itself, and only now.
    BOOST_TEST(n.admin(1, "release", "{}").first == 409U);
    const auto released = n.admin(0, "release", "{}");
    BOOST_REQUIRE_MESSAGE(released.first == 200U, released.second);
    BOOST_TEST(std::filesystem::exists(ddb::migration::released_marker(n.dirs.at(0)->path)));
    all_present(n, 3, acked);

    // Node 1 leaves: a start without the data role takes the release and
    // records that it left its groups. Every acknowledged write is still
    // there without it.
    n.stop(0);
    auto as_front_end = n.config_of(0);
    as_front_end.roles = kythira::layers::role_set::parse("gateway,front_end");
    BOOST_TEST(!ddb::migration::check_held_replicas(as_front_end).has_value());
    BOOST_TEST(ddb::migration::joining(n.config_of(0)));
    all_present(n, 1, acked);

    // It comes back as a data node: it joins (founds nothing), keeps its
    // founding range, and still reaches node 4, which its settings do not
    // list, from what the evacuation taught it.
    n.start(0);
    BOOST_REQUIRE(n.wait_for_log(0, "serving", std::chrono::seconds{60}));
    BOOST_TEST(n.groups_of(0).empty());
    {
        writer w(n, "b");
        std::this_thread::sleep_for(std::chrono::milliseconds{500});
        const auto [status, body] =
            n.admin(2, "evacuate",
                    json::serialize(json::object{{"node", "4"}, {"targets", json::array{"1"}}}));
        BOOST_REQUIRE_MESSAGE(status == 202U, body);
        n.wait_evacuated(2, std::chrono::seconds{240});
        std::this_thread::sleep_for(std::chrono::milliseconds{500});
        const auto more = w.stop();
        BOOST_TEST(more.size() > 10U);
        acked.insert(acked.end(), more.begin(), more.end());
    }
    BOOST_TEST(n.groups_of(0) == n.groups_of(1));
    const auto back = n.admin(3, "release", "{}");
    BOOST_REQUIRE_MESSAGE(back.first == 200U, back.second);
    n.stop(3);
    all_present(n, 0, acked);
    all_present(n, 2, acked);
    for (int i = 0; i < four_nodes::k_count; ++i) {
        if (n.failures.at(i)) {
            std::rethrow_exception(n.failures.at(i));
        }
    }
}
