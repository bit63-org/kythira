// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// DynamoDB's migration paths (.kiro/specs/dynamodb-independent-layers/
// task 8, Requirements 11.3, 11.4, 12.3 and 12.5), in process. Each path
// runs both ways under a workload of plain, conditional and transactional
// writes on a table with a stream and a GSI, and ends with the same checks:
//
// - every acknowledged write reads back, and a conditional put of a key
//   that exists is refused;
// - a counter advanced only by conditional updates holds at least the
//   acknowledged advances and at most those plus the ones whose answer was
//   lost;
// - transfers between two accounts in transactions never change their sum,
//   neither in a TransactGetItems taken during the run nor at the end;
// - every acknowledged put is in the stream exactly once, nothing is in it
//   twice, and each shard's sequence numbers rise;
// - the GSI converges on the table.
//
// The paths: the gateway role split off and folded back, the front-end
// role split off and folded back, the data role evacuated to a data-only
// node and back (with the joining node's split id range), the change log
// moved to a segment node's volume and back by replica replacement and by
// the in-place store move, and the whole way from co-located nodes to a
// four-way split and back, stopping and reversing half way.
//
// The memory engine keeps nothing across a restart, so a node that changes
// roles here is one whose replicas moved away first (evacuation), or one
// that holds none (a gateway or front end); the change log's own moves are
// the store move and replica replacement. The docker-chaos scenario runs
// the same path with restarts on disk.

#define BOOST_TEST_MODULE dynamodb_migration_paths_test

#include "dynamodb_cluster_fixture.hpp"
#include "run_cluster.hpp"
#include "test_ports.hpp"

#include <kythira/dynamodb/migration.hpp>
#include <kythira/dynamodb/segment_node.hpp>

#include <boost/json.hpp>
#include <boost/test/unit_test.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

// The default (Folly) backend needs folly::Init before the first Raft
// timer asks for folly's Timekeeper singleton.
#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("dynamodb_migration_paths_test"), nullptr};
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
using dynamodb_cluster_test::answer;
using dynamodb_cluster_test::cluster;
using dynamodb_cluster_test::watchdog;

constexpr std::string_view k_forward = "0123456789abcdef-migration-paths";
constexpr std::string_view k_streams = "DynamoDBStreams_20120810";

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

/// One node on its own thread: `run(log, wait)` serves until `wait`
/// returns, which `stop()` makes it do.
class node_runner {
public:
    using log_fn = std::function<void(bool, std::string_view)>;
    using body_fn = std::function<void(const log_fn&, const std::function<void()>&)>;

    node_runner(std::string name, body_fn run) : _name(std::move(name)) {
        _thread = std::thread([this, run = std::move(run)] {
            try {
                run(
                    [this](bool, std::string_view line) {
                        {
                            const std::lock_guard lock(_mu);
                            _logs.emplace_back(line);
                        }
                        _cv.notify_all();
                    },
                    [this] {
                        std::unique_lock lock(_mu);
                        _cv.wait(lock, [this] { return _stopping; });
                    });
            } catch (...) {
                const std::lock_guard lock(_mu);
                _failure = std::current_exception();
                _logs.emplace_back("failed to run");
            }
            _cv.notify_all();
        });
    }
    node_runner(const node_runner&) = delete;
    auto operator=(const node_runner&) -> node_runner& = delete;
    node_runner(node_runner&&) = delete;
    auto operator=(node_runner&&) -> node_runner& = delete;
    ~node_runner() { stop(); }

    void stop() {
        if (!_thread.joinable()) {
            return;
        }
        {
            const std::lock_guard lock(_mu);
            _stopping = true;
        }
        _cv.notify_all();
        const watchdog w("stopping " + _name, std::chrono::seconds{120}, [this] { report(); });
        _thread.join();
        rethrow();
    }

    auto wait_for_log(std::string_view text, std::chrono::seconds limit) -> bool {
        std::unique_lock lock(_mu);
        return _cv.wait_for(lock, limit, [&] {
            return _failure != nullptr ||
                   std::any_of(_logs.begin(), _logs.end(), [&](const std::string& l) {
                       return l.find(text) != std::string::npos;
                   });
        }) && _failure == nullptr;
    }

    void rethrow() {
        std::exception_ptr f;
        {
            const std::lock_guard lock(_mu);
            f = _failure;
            _failure = nullptr;
        }
        if (f) {
            report();
            std::rethrow_exception(f);
        }
    }

    void report() {
        std::unique_lock lock(_mu, std::try_to_lock);
        if (!lock.owns_lock()) {
            return;
        }
        std::cerr << _name << "'s last log lines:\n";
        for (std::size_t j = _logs.size() > 25 ? _logs.size() - 25 : 0; j < _logs.size(); ++j) {
            std::cerr << "  " << _logs.at(j) << "\n";
        }
    }

private:
    std::string _name;
    std::mutex _mu;
    std::condition_variable _cv;
    bool _stopping = false;
    std::vector<std::string> _logs;
    std::exception_ptr _failure;
    std::thread _thread;
};

/// A call to the gateway on `port`, retried while the answer is a server
/// error or the connection fails, as an SDK retries; empty when no answer
/// came.
auto call(std::uint16_t port, std::string_view op, const std::string& body,
          std::string_view target = "DynamoDB_20120810",
          std::chrono::seconds limit = std::chrono::seconds{60}) -> std::optional<answer> {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    std::optional<answer> last;
    while (true) {
        try {
            last = cluster::call_at(port, "us-east-1", op, body, target);
        } catch (const std::exception&) {
            last.reset();
        }
        if ((last && last->status < 500U) || std::chrono::steady_clock::now() > deadline) {
            return last;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

/// One attempt, no retry: what the workload sends, so that an answer it
/// never got counts as unknown rather than being sent again.
auto call_once(std::uint16_t port, std::string_view op, const std::string& body)
    -> std::optional<answer> {
    try {
        return cluster::call_at(port, "us-east-1", op, body);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

auto must(std::uint16_t port, std::string_view op, const std::string& body,
          std::string_view target = "DynamoDB_20120810") -> json::object {
    const auto a = call(port, op, body, target);
    BOOST_REQUIRE_MESSAGE(a && a->status == 200U,
                          std::string(op) + " through " + std::to_string(port) + ": " +
                              (a ? a->type() + " " + a->message() : std::string("no answer")));
    return a->body;
}

/// A JSON number or numeric string as an integer.
auto number(const json::value& v) -> std::int64_t {
    if (v.is_string()) {
        return std::stoll(std::string(v.as_string()));
    }
    if (v.is_uint64()) {
        return static_cast<std::int64_t>(v.as_uint64());
    }
    if (v.is_double()) {
        return static_cast<std::int64_t>(v.as_double());
    }
    if (!v.is_int64()) {
        throw std::runtime_error("not a number: " + json::serialize(v));
    }
    return v.as_int64();
}

/// Creates `orders` (pk, a stream, the `by-g` GSI on g) and waits until it
/// and its index are ACTIVE; seeds the counter and the two accounts.
void create_orders(std::uint16_t port) {
    const auto created = call(
        port, "CreateTable",
        R"({"TableName":"orders","BillingMode":"PAY_PER_REQUEST",)"
        R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"},)"
        R"({"AttributeName":"g","AttributeType":"S"}],)"
        R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],)"
        R"("GlobalSecondaryIndexes":[{"IndexName":"by-g","KeySchema":)"
        R"([{"AttributeName":"g","KeyType":"HASH"}],"Projection":{"ProjectionType":"ALL"}}],)"
        R"("StreamSpecification":{"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"}})");
    BOOST_REQUIRE_MESSAGE(
        created && (created->status == 200U || created->type() == "ResourceInUseException"),
        (created ? json::serialize(created->body) : std::string("no answer")));
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    for (;;) {
        const auto d = call(port, "DescribeTable", R"({"TableName":"orders"})");
        bool active = false;
        if (d && d->status == 200U) {
            const auto& t = d->body.at("Table").as_object();
            active = t.at("TableStatus").as_string() == "ACTIVE";
            if (const auto* g = t.if_contains("GlobalSecondaryIndexes")) {
                for (const auto& i : g->as_array()) {
                    active = active && i.at("IndexStatus").as_string() == "ACTIVE";
                }
            }
        }
        if (active) {
            break;
        }
        BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline, "orders never ACTIVE");
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    (void)must(port, "PutItem",
               R"({"TableName":"orders","Item":{"pk":{"S":"ctr"},"v":{"N":"0"}}})");
    (void)must(port, "PutItem",
               R"({"TableName":"orders","Item":{"pk":{"S":"acct-a"},"bal":{"N":"500"}}})");
    (void)must(port, "PutItem",
               R"({"TableName":"orders","Item":{"pk":{"S":"acct-b"},"bal":{"N":"500"}}})");
}

/// Plain, conditional and transactional writes on three threads, through
/// whichever gateway `entry` names at the time; what was acknowledged, what
/// was refused, and what never got an answer.
class workload {
public:
    explicit workload(std::uint16_t entry) : _entry(entry) {
        _threads.emplace_back([this] { puts(); });
        _threads.emplace_back([this] { counter(); });
        _threads.emplace_back([this] { transfers(); });
    }
    workload(const workload&) = delete;
    auto operator=(const workload&) -> workload& = delete;
    workload(workload&&) = delete;
    auto operator=(workload&&) -> workload& = delete;
    ~workload() { stop(); }

    /// Clients move to the gateway on `port`.
    void move_to(std::uint16_t port) { _entry.store(port, std::memory_order_release); }
    [[nodiscard]] auto entry() const -> std::uint16_t {
        return _entry.load(std::memory_order_acquire);
    }

    /// Lets the workload run for `d`, failing the test if no write was
    /// acknowledged meanwhile (the step stalled every client).
    void run_for(std::chrono::milliseconds d, std::string_view step) {
        const auto before = progress();
        std::this_thread::sleep_for(d);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (progress() == before && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        BOOST_TEST_INFO("step: " << step);
        BOOST_TEST(progress() > before);
        if (progress() == before && on_stall) {
            on_stall();
        }
    }

    /// Called when a step stalls every client: the nodes' logs.
    std::function<void()> on_stall;

    void stop() {
        _stop.store(true, std::memory_order_release);
        for (auto& t : _threads) {
            if (t.joinable()) {
                t.join();
            }
        }
    }

    /// The checks every path ends with, through the gateway on `port`.
    void verify(std::uint16_t port) {
        stop();
        const std::lock_guard lock(_mu);
        BOOST_TEST_MESSAGE("workload: " << _acked.size() << " puts acknowledged, "
                                        << _unknown.size() << " unknown; counter " << _advanced
                                        << " advanced, " << _counter_unknown << " unknown; "
                                        << _transfers << " transfers");
        BOOST_TEST(_acked.size() > 20U);
        BOOST_TEST(_advanced > 5);
        BOOST_TEST(_transfers > 5);
        // Every acknowledged put reads back.
        for (const auto& key : _acked) {
            const auto got =
                call(port, "GetItem",
                     R"({"TableName":"orders","ConsistentRead":true,"Key":{"pk":{"S":")" + key +
                         R"("}}})");
            BOOST_TEST_INFO("acknowledged put " << key);
            BOOST_TEST((got && got->status == 200U && got->body.contains("Item")));
        }
        // Conditions held: no second put of an existing key went through.
        BOOST_TEST(_condition_violations == 0);
        // The counter: every acknowledged advance, and no more than those
        // plus the ones whose answer was lost.
        const auto ctr =
            must(port, "GetItem",
                 R"({"TableName":"orders","ConsistentRead":true,"Key":{"pk":{"S":"ctr"}}})");
        const auto v = number(ctr.at("Item").at("v").at("N"));
        BOOST_TEST(v >= _advanced);
        BOOST_TEST(v <= _advanced + _counter_unknown);
        // Transactions: the two balances always sum to 1000.
        BOOST_TEST(_sum_violations == 0);
        BOOST_TEST(_sum_reads > 0);
        BOOST_TEST(balance_sum(port) == 1000);
        verify_stream(port);
        verify_index(port);
    }

private:
    [[nodiscard]] auto progress() -> std::size_t {
        const std::lock_guard lock(_mu);
        return _acked.size() + static_cast<std::size_t>(_advanced + _transfers);
    }

    [[nodiscard]] auto stopping() const -> bool { return _stop.load(std::memory_order_acquire); }

    void pace() const { std::this_thread::sleep_for(std::chrono::milliseconds{15}); }

    /// Unique keys: each acknowledged once, then put again on condition
    /// that it does not exist, which must be refused.
    void puts() {
        for (int k = 0; !stopping(); ++k) {
            const auto key = "s-" + std::to_string(k);
            const auto item = R"({"TableName":"orders","Item":{"pk":{"S":")" + key +
                              R"("},"g":{"S":"g)" + std::to_string(k % 4) + R"("},"v":{"N":")" +
                              std::to_string(k) + R"("}})";
            const auto a = call_once(entry(), "PutItem", item + "}");
            if (a && a->status == 200U) {
                const std::lock_guard lock(_mu);
                _acked.push_back(key);
            } else if (!a || a->status >= 500U) {
                const std::lock_guard lock(_mu);
                _unknown.push_back(key);
            }
            if (a && a->status == 200U && k % 5 == 0) {
                const auto again =
                    call_once(entry(), "PutItem",
                              item + R"x(,"ConditionExpression":"attribute_not_exists(pk)"})x");
                if (again && again->status == 200U) {
                    const std::lock_guard lock(_mu);
                    ++_condition_violations;
                }
            }
            pace();
        }
    }

    /// A counter advanced only by `v = :seen` updates.
    void counter() {
        std::int64_t seen = 0;
        const auto reread = [this, &seen] {
            const auto r = call_once(
                entry(), "GetItem",
                R"({"TableName":"orders","ConsistentRead":true,"Key":{"pk":{"S":"ctr"}}})");
            if (r && r->status == 200U && r->body.contains("Item")) {
                seen = number(r->body.at("Item").at("v").at("N"));
                return true;
            }
            return false;
        };
        bool synced = reread();
        while (!stopping()) {
            if (!synced) {
                synced = reread();
                pace();
                continue;
            }
            const auto a = call_once(
                entry(), "UpdateItem",
                R"({"TableName":"orders","Key":{"pk":{"S":"ctr"}},"UpdateExpression":"SET v = :n",)"
                R"("ConditionExpression":"v = :s","ExpressionAttributeValues":{":n":{"N":")" +
                    std::to_string(seen + 1) + R"("},":s":{"N":")" + std::to_string(seen) +
                    R"("}}})");
            if (a && a->status == 200U) {
                ++seen;
                const std::lock_guard lock(_mu);
                ++_advanced;
            } else if (a && a->type() == "ConditionalCheckFailedException") {
                synced = reread();
            } else if (!a || a->status >= 500U) {
                {
                    const std::lock_guard lock(_mu);
                    ++_counter_unknown;
                }
                synced = reread();
            }
            pace();
        }
    }

    /// One unit moved between the accounts per transaction, alternating;
    /// every fifth turn both balances read in one TransactGetItems.
    void transfers() {
        for (int k = 0; !stopping(); ++k) {
            const auto* const from = k % 2 == 0 ? "acct-a" : "acct-b";
            const auto* const to = k % 2 == 0 ? "acct-b" : "acct-a";
            const auto a = call_once(
                entry(), "TransactWriteItems",
                std::string(
                    R"({"TransactItems":[{"Update":{"TableName":"orders","Key":{"pk":{"S":")") +
                    from +
                    R"("}},"UpdateExpression":"SET bal = bal - :one",)"
                    R"("ConditionExpression":"bal >= :one","ExpressionAttributeValues":{":one":{"N":"1"}}}},)"
                    R"({"Update":{"TableName":"orders","Key":{"pk":{"S":")" +
                    to +
                    R"("}},"UpdateExpression":"SET bal = bal + :one",)"
                    R"("ExpressionAttributeValues":{":one":{"N":"1"}}}}]})");
            if (a && a->status == 200U) {
                const std::lock_guard lock(_mu);
                ++_transfers;
            }
            if (k % 5 == 0) {
                const auto r = call_once(
                    entry(), "TransactGetItems",
                    R"({"TransactItems":[{"Get":{"TableName":"orders","Key":{"pk":{"S":"acct-a"}}}},)"
                    R"({"Get":{"TableName":"orders","Key":{"pk":{"S":"acct-b"}}}}]})");
                if (r && r->status == 200U) {
                    const auto& got = r->body.at("Responses").as_array();
                    const auto sum = number(got.at(0).at("Item").at("bal").at("N")) +
                                     number(got.at(1).at("Item").at("bal").at("N"));
                    const std::lock_guard lock(_mu);
                    ++_sum_reads;
                    if (sum != 1000) {
                        ++_sum_violations;
                    }
                }
            }
            pace();
        }
    }

    static auto balance_sum(std::uint16_t port) -> std::int64_t {
        std::int64_t sum = 0;
        for (const auto* key : {"acct-a", "acct-b"}) {
            const auto r = must(
                port, "GetItem",
                std::string(R"({"TableName":"orders","ConsistentRead":true,"Key":{"pk":{"S":")") +
                    key + R"("}}})");
            sum += number(r.at("Item").at("bal").at("N"));
        }
        return sum;
    }

    /// Every record of the stream, shard by shard from its start.
    void verify_stream(std::uint16_t port) {
        const auto d = must(port, "DescribeTable", R"({"TableName":"orders"})");
        const std::string arn(d.at("Table").at("LatestStreamArn").as_string());
        const auto s = must(port, "DescribeStream", R"({"StreamArn":")" + arn + R"("})", k_streams);
        std::map<std::string, int> inserts;
        std::size_t shards = 0;
        for (const auto& shard : s.at("StreamDescription").at("Shards").as_array()) {
            ++shards;
            const std::string id(shard.at("ShardId").as_string());
            const auto it = must(port, "GetShardIterator",
                                 R"({"StreamArn":")" + arn + R"(","ShardId":")" + id +
                                     R"(","ShardIteratorType":"TRIM_HORIZON"})",
                                 k_streams);
            std::string iterator(it.at("ShardIterator").as_string());
            std::string last_seq;
            for (int page = 0; page < 500 && !iterator.empty(); ++page) {
                const auto r = must(port, "GetRecords",
                                    R"({"ShardIterator":")" + iterator + R"("})", k_streams);
                const auto& records = r.at("Records").as_array();
                for (const auto& rec : records) {
                    const std::string seq(rec.at("dynamodb").at("SequenceNumber").as_string());
                    // Sequence numbers are decimal strings: longer is larger.
                    const bool rises = last_seq.empty() || seq.size() > last_seq.size() ||
                                       (seq.size() == last_seq.size() && seq > last_seq);
                    BOOST_TEST_INFO("shard " << id << ": " << last_seq << " then " << seq);
                    BOOST_TEST(rises);
                    last_seq = seq;
                    const std::string key(
                        rec.at("dynamodb").at("Keys").at("pk").at("S").as_string());
                    if (key.starts_with("s-") && rec.at("eventName").as_string() == "INSERT") {
                        ++inserts[key];
                    }
                }
                const auto* next = r.if_contains("NextShardIterator");
                if (records.empty() || next == nullptr || !next->is_string()) {
                    break;
                }
                iterator = std::string(next->as_string());
            }
        }
        BOOST_TEST(shards > 0U);
        for (const auto& key : _acked) {
            BOOST_TEST_INFO("acknowledged put " << key << " in the stream");
            BOOST_TEST(inserts[key] == 1);
        }
        for (const auto& [key, n] : inserts) {
            BOOST_TEST_INFO("stream record of " << key);
            BOOST_TEST(n <= 1);
        }
    }

    /// Items counted by a Scan, following its pages.
    static auto count(std::uint16_t port, const std::string& scan) -> std::int64_t {
        std::int64_t n = 0;
        std::string start;
        for (int page = 0; page < 1000; ++page) {
            auto body = scan;
            if (!start.empty()) {
                body.insert(body.size() - 1, R"(,"ExclusiveStartKey":)" + start);
            }
            const auto r = must(port, "Scan", body);
            n += number(r.at("Count"));
            const auto* last = r.if_contains("LastEvaluatedKey");
            if (last == nullptr) {
                break;
            }
            start = json::serialize(*last);
        }
        return n;
    }

    /// The GSI holds every item that has `g`, once it has caught up.
    void verify_index(std::uint16_t port) {
        const auto base =
            count(port, R"({"TableName":"orders","ConsistentRead":true,"Select":"COUNT",)"
                        R"x("FilterExpression":"attribute_exists(g)"})x");
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        std::int64_t indexed = -1;
        while (std::chrono::steady_clock::now() < deadline) {
            indexed = count(port, R"({"TableName":"orders","IndexName":"by-g","Select":"COUNT"})");
            if (indexed == base) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
        BOOST_TEST_INFO("base " << base << ", by-g " << indexed);
        BOOST_TEST(indexed == base);
        BOOST_TEST(base >= static_cast<std::int64_t>(_acked.size()));
    }

    std::atomic<std::uint16_t> _entry;
    std::atomic<bool> _stop{false};
    std::mutex _mu;
    std::vector<std::string> _acked;
    std::vector<std::string> _unknown;
    int _condition_violations = 0;
    std::int64_t _advanced = 0;
    std::int64_t _counter_unknown = 0;
    std::int64_t _transfers = 0;
    int _sum_reads = 0;
    int _sum_violations = 0;
    std::vector<std::thread> _threads;
};

/// Up to four data nodes (1-3 found the cluster, 4 joins), a front end and
/// a gateway on their own, and three segment nodes (21-23) when asked for.
struct layers {
    static constexpr int k_data = 4;
    static constexpr int k_segment_nodes = 3;

    explicit layers(bool segment_layer = false) {
        for (int i = 0; i < k_data; ++i) {
            gateway_ports.at(i) = kythira::testing::free_port();
            raft_ports.at(i) = kythira::testing::free_port();
            dirs.at(i) = std::make_unique<temp_dir>("kythira-ddb-paths-" + std::to_string(i));
        }
        front_end_port = kythira::testing::free_port();
        gateway_port = kythira::testing::free_port();
        if (segment_layer) {
            start_segment_nodes();
        }
    }
    layers(const layers&) = delete;
    auto operator=(const layers&) -> layers& = delete;
    layers(layers&&) = delete;
    auto operator=(layers&&) -> layers& = delete;
    ~layers() {
        gateway.reset();
        front_end.reset();
        for (auto& d : data) {
            d.reset();
        }
        for (auto& s : segments) {
            if (s) {
                s->stop();
            }
        }
    }

    [[nodiscard]] static auto id(int i) -> std::string { return std::to_string(i + 1); }
    [[nodiscard]] auto raft_url(int i) const -> std::string {
        return "http://127.0.0.1:" + std::to_string(raft_ports.at(i));
    }
    [[nodiscard]] auto address(int i) const -> std::string {
        return "127.0.0.1:" + std::to_string(gateway_ports.at(i));
    }

    [[nodiscard]] auto base_vars(std::uint16_t port) const -> std::map<std::string, std::string> {
        return {
            {"KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT", "1"},
            {"KYTHIRA_DYNAMODB_BIND", "127.0.0.1"},
            {"KYTHIRA_DYNAMODB_PORT", std::to_string(port)},
            {"KYTHIRA_DYNAMODB_STATIC_KEYS",
             "AKIDADMIN:" + std::string(dynamodb_cluster_test::k_secret) +
                 ":111122223333:admin:admin"},
            {"KYTHIRA_DYNAMODB_FORWARD_SECRET", std::string(k_forward)},
        };
    }

    /// Data node `i`'s settings with `roles`. Nodes 1-3 know each other;
    /// node 4 knows all four, and the founders learn it from the evacuation
    /// that names it.
    [[nodiscard]] auto data_config(int i, const std::string& roles) const -> ddb::gateway_config {
        const int known = i == 3 ? k_data : 3;
        std::string peers;
        std::string gateways;
        for (int j = 0; j < known; ++j) {
            peers += (j == 0 ? "" : ",") + id(j) + "=" + raft_url(j);
            if (j != i) {
                gateways += (gateways.empty() ? "" : ",") + id(j) + "=" + address(j);
            }
        }
        auto vars = base_vars(gateway_ports.at(i));
        vars["KYTHIRA_DYNAMODB_ROLES"] = roles;
        vars["KYTHIRA_DYNAMODB_NODE_ID"] = id(i);
        vars["KYTHIRA_DYNAMODB_PEERS"] = peers;
        vars["KYTHIRA_DYNAMODB_VOTERS"] = "1,2,3";
        vars["KYTHIRA_DYNAMODB_RAFT_BIND"] = "127.0.0.1";
        vars["KYTHIRA_DYNAMODB_RAFT_PORT"] = std::to_string(raft_ports.at(i));
        vars["KYTHIRA_DYNAMODB_PEER_GATEWAYS"] = gateways;
        vars["KYTHIRA_DYNAMODB_DATA_DIR"] = dirs.at(i)->path.string();
        if (!segment_list.empty()) {
            vars["KYTHIRA_DYNAMODB_SEGMENT_NODES"] = segment_list;
        }
        return cluster::parse(vars);
    }

    void start_data(int i, const std::string& roles = "gateway,front_end,data,segments") {
        const auto cfg = data_config(i, roles);
        data.at(i) = std::make_unique<node_runner>(
            "data node " + id(i), [cfg](const auto& log, const auto& wait) {
                using storage = dynamodb_gateway::memory_storage;
                dynamodb_gateway::run_cluster<storage>(
                    cfg, std::make_shared<storage::engine_type>(),
                    [](std::uint64_t) { return storage::persistence_engine_type{}; }, log, wait);
            });
        BOOST_REQUIRE_MESSAGE(data.at(i)->wait_for_log("serving", std::chrono::seconds{90}),
                              "data node " + id(i) + " did not start");
    }

    /// Stops data node `i`. With `left`, as a node that then starts
    /// without the data role does: it takes the release and records that
    /// it left its groups, so its next start as a data node joins.
    void stop_data(int i, bool left = false) {
        data.at(i).reset();
        if (left) {
            auto cfg = data_config(i, "gateway,front_end,data,segments");
            cfg.roles = kythira::layers::role_set::parse("gateway,front_end");
            BOOST_REQUIRE(!ddb::migration::check_held_replicas(cfg).has_value());
            BOOST_REQUIRE(
                ddb::migration::joining(data_config(i, "gateway,front_end,data,segments")));
        }
    }

    void report() {
        for (auto& d : data) {
            if (d) {
                d->report();
            }
        }
        if (front_end) {
            front_end->report();
        }
        if (gateway) {
            gateway->report();
        }
    }

    /// A front end on its own over data nodes `over`: `gateway,front_end`
    /// serves clients, `front_end` serves a gateway.
    void start_front_end(const std::string& roles, const std::vector<int>& over) {
        auto vars = base_vars(front_end_port);
        vars["KYTHIRA_DYNAMODB_ROLES"] = roles;
        std::string nodes;
        for (const int i : over) {
            nodes += (nodes.empty() ? "" : ",") + address(i);
        }
        vars["KYTHIRA_DYNAMODB_DATA_NODES"] = nodes;
        vars["KYTHIRA_DYNAMODB_FRONT_ENDS"] = "4";
        const auto cfg = cluster::parse(vars);
        front_end =
            std::make_unique<node_runner>("front end", [cfg](const auto& log, const auto& wait) {
                dynamodb_gateway::run_front_end(cfg, log, wait);
            });
        BOOST_REQUIRE(front_end->wait_for_log("serving", std::chrono::seconds{60}));
    }

    /// A gateway on its own, handing calls to the front ends on `ports`.
    void start_gateway(const std::vector<std::uint16_t>& ports) {
        auto vars = base_vars(gateway_port);
        vars["KYTHIRA_DYNAMODB_ROLES"] = "gateway";
        std::string nodes;
        for (const auto p : ports) {
            nodes += (nodes.empty() ? "" : ",") + std::string("127.0.0.1:") + std::to_string(p);
        }
        vars["KYTHIRA_DYNAMODB_FRONT_END_NODES"] = nodes;
        const auto cfg = cluster::parse(vars);
        gateway =
            std::make_unique<node_runner>("gateway", [cfg](const auto& log, const auto& wait) {
                dynamodb_gateway::run_gateway_relay(cfg, log, wait);
            });
        BOOST_REQUIRE(gateway->wait_for_log("serving", std::chrono::seconds{60}));
    }

    void start_segment_nodes() {
        for (int s = 0; s < k_segment_nodes; ++s) {
            segment_ports.at(s) = kythira::testing::free_port();
            segment_list += (s == 0 ? "" : ",") + std::to_string(21 + s) +
                            "=127.0.0.1:" + std::to_string(segment_ports.at(s));
        }
        for (int s = 0; s < k_segment_nodes; ++s) {
            const auto sid = std::to_string(21 + s);
            auto vars = base_vars(segment_ports.at(s));
            vars["KYTHIRA_DYNAMODB_ROLES"] = "segments";
            vars["KYTHIRA_DYNAMODB_NODE_ID"] = sid;
            vars["KYTHIRA_DYNAMODB_SEGMENT_NODES"] = segment_list;
            vars["KYTHIRA_DYNAMODB_DATA_DIR"] = (segment_root.path / ("seg-" + sid)).string();
            segments.at(s) = std::make_unique<ddb::segment_node>(cluster::parse(vars));
            segments.at(s)->start();
        }
    }

    /// A migration admin call to data node `i`.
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

    /// Evacuates data node `from` to `to` (a target outside the founders'
    /// settings is named with its addresses), asked of node `via`, and
    /// waits until it is done and `from` released.
    void evacuate(int from, int to, int via) {
        json::value target = json::string(id(to));
        if (to == 3) {
            target = json::object{{"id", id(to)}, {"raft", raft_url(to)}, {"gateway", address(to)}};
        }
        const auto [status, body] = admin(
            via, "evacuate",
            json::serialize(json::object{{"node", id(from)}, {"targets", json::array{target}}}));
        BOOST_REQUIRE_MESSAGE(status == 202U, body);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{240};
        std::string last;
        for (;;) {
            const auto [s, b] = admin(via, "evacuate/status", "{}");
            last = b;
            if (s == 200U && json::parse(b).as_object().at("done").as_bool()) {
                break;
            }
            BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline,
                                  "the evacuation did not finish: " + last);
            std::this_thread::sleep_for(std::chrono::milliseconds{250});
        }
        const auto released = admin(from, "release", "{}");
        BOOST_REQUIRE_MESSAGE(released.first == 200U, released.second);
    }

    /// The change log of data node `i` moved in place; the report.
    auto store_move(int i, const std::string& request) -> json::object {
        const auto [status, body] = admin(i, "store-move", request);
        BOOST_REQUIRE_MESSAGE(status == 202U, body);
        for (int tries = 0; tries < 1200; ++tries) {
            const auto [s, b] = admin(i, "store-move/status", "{}");
            if (s == 200U) {
                auto v = json::parse(b).as_object();
                if (v.at("state").as_string() != "running") {
                    BOOST_REQUIRE_MESSAGE(v.at("state").as_string() == "done", b);
                    return v;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        BOOST_FAIL("the store move did not finish");
        return {};
    }

    std::array<std::uint16_t, k_data> gateway_ports{};
    std::array<std::uint16_t, k_data> raft_ports{};
    std::array<std::unique_ptr<temp_dir>, k_data> dirs{};
    std::uint16_t front_end_port = 0;
    std::uint16_t gateway_port = 0;
    temp_dir segment_root{"kythira-ddb-paths-segments"};
    std::array<std::uint16_t, k_segment_nodes> segment_ports{};
    std::string segment_list;
    std::array<std::unique_ptr<ddb::segment_node>, k_segment_nodes> segments{};
    std::array<std::unique_ptr<node_runner>, k_data> data{};
    std::unique_ptr<node_runner> front_end;
    std::unique_ptr<node_runner> gateway;
    watchdog lifetime{"the migration path test", std::chrono::seconds{1200}, [this] {
                          for (auto& d : data) {
                              if (d) {
                                  d->report();
                              }
                          }
                      }};
};

constexpr auto k_step = std::chrono::milliseconds{1500};

/// A step that stalls every client reports each node's last log lines and
/// its view of the evacuation.
void report_stalls(layers& l, workload& w) {
    w.on_stall = [&l] {
        l.report();
        for (int i = 0; i < layers::k_data; ++i) {
            if (l.data.at(i)) {
                BOOST_TEST_MESSAGE("node " << layers::id(i) << "'s evacuation view: "
                                           << l.admin(i, "evacuate/status", "{}").second);
            }
        }
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_gateway_role_splits_off_and_folds_back) {
    layers l;
    for (int i = 0; i < 3; ++i) {
        l.start_data(i);
    }
    create_orders(l.gateway_ports.at(0));
    workload w(l.gateway_ports.at(0));
    report_stalls(l, w);
    w.run_for(k_step, "co-located");
    // A gateway on its own in front of two voters' front ends takes the
    // clients.
    l.start_gateway({l.gateway_ports.at(1), l.gateway_ports.at(2)});
    w.move_to(l.gateway_port);
    w.run_for(k_step, "gateway split off");
    // Back: clients return to a co-located gateway and the lone one goes.
    w.move_to(l.gateway_ports.at(2));
    w.run_for(k_step, "gateway folded back");
    l.gateway.reset();
    w.run_for(k_step, "gateway gone");
    w.verify(l.gateway_ports.at(0));
}

BOOST_AUTO_TEST_CASE(the_front_end_role_splits_off_and_folds_back) {
    layers l;
    for (int i = 0; i < 3; ++i) {
        l.start_data(i);
    }
    create_orders(l.gateway_ports.at(0));
    workload w(l.gateway_ports.at(0));
    report_stalls(l, w);
    w.run_for(k_step, "co-located");
    // A front end with no replica, over two of the voters, takes the
    // clients.
    l.start_front_end("gateway,front_end", {1, 2});
    w.move_to(l.front_end_port);
    w.run_for(k_step, "front end split off");
    w.move_to(l.gateway_ports.at(1));
    w.run_for(k_step, "front end folded back");
    l.front_end.reset();
    w.run_for(k_step, "front end gone");
    w.verify(l.gateway_ports.at(1));
}

BOOST_AUTO_TEST_CASE(the_change_log_moves_in_place_to_a_volume_and_back) {
    layers l(true);
    for (int i = 0; i < 3; ++i) {
        l.start_data(i);
    }
    create_orders(l.gateway_ports.at(0));
    workload w(l.gateway_ports.at(0));
    report_stalls(l, w);
    w.run_for(k_step, "change logs local");
    // Every voter's change log onto a volume of its own, one at a time,
    // under writes.
    for (int i = 0; i < 3; ++i) {
        const auto r = l.store_move(
            i, R"({"to":"volume","segment_node":")" + std::to_string(21 + i) + R"("})");
        BOOST_TEST(number(r.at("epoch")) == 1);
        w.run_for(k_step, "change log " + layers::id(i) + " on a volume");
    }
    for (int s = 0; s < layers::k_segment_nodes; ++s) {
        BOOST_TEST(l.segments.at(s)->volumes().size() == 1U);
    }
    // And back to each node's own directory.
    for (int i = 0; i < 3; ++i) {
        const auto r = l.store_move(i, R"({"to":"local"})");
        BOOST_TEST(number(r.at("epoch")) == 2);
        w.run_for(k_step, "change log " + layers::id(i) + " local again");
    }
    w.verify(l.gateway_ports.at(0));
}

namespace {

/// The groups data node `i` holds, from its own view.
auto groups_of(layers& l, int i) -> std::set<std::uint64_t> {
    const auto [status, body] = l.admin(i, "evacuate/status", R"({"scope":"node"})");
    std::set<std::uint64_t> out;
    BOOST_TEST_MESSAGE("node " << layers::id(i) << "'s view: " << status << " " << body);
    if (status == 200U) {
        // Named: a range-for over a member of the parsed temporary would
        // outlive it.
        const auto view = json::parse(body);
        for (const auto& g : view.as_object().at("groups").as_array()) {
            out.insert(static_cast<std::uint64_t>(number(g)));
        }
    }
    return out;
}

/// Voter 1's replicas move to node 4 (started with `roles`) and back, under
/// `w`, whose clients stay off nodes 1 and 4. `away` runs while voter 1
/// holds nothing.
void evacuate_and_back(layers& l, workload& w, const std::string& roles,
                       const std::function<void()>& away = {}) {
    l.start_data(3, roles);
    // Node 4 founded nothing, yet claims its split id range through a
    // founder's catalog: the first one above the founders'.
    BOOST_REQUIRE(l.data.at(3)->wait_for_log("claimed split id range 3", std::chrono::seconds{60}));
    BOOST_TEST(groups_of(l, 3).empty());
    const auto held = groups_of(l, 0);
    BOOST_REQUIRE(held.size() >= 2U);
    l.evacuate(0, 3, 1);
    BOOST_TEST(groups_of(l, 3) == held);
    w.run_for(k_step, "voter 1 evacuated to node 4");
    // Voter 1 leaves, and comes back as a data node that joins.
    l.stop_data(0, /*left=*/true);
    if (away) {
        away();
    }
    w.run_for(k_step, "voter 1 gone");
    l.start_data(0);
    BOOST_TEST(groups_of(l, 0).empty());
    l.evacuate(3, 0, 2);
    BOOST_TEST(groups_of(l, 0) == groups_of(l, 1));
    l.stop_data(3);
    w.run_for(k_step, "node 4 gone");
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_data_role_moves_to_a_data_only_node_and_back) {
    layers l;
    for (int i = 0; i < 3; ++i) {
        l.start_data(i);
    }
    create_orders(l.gateway_ports.at(1));
    workload w(l.gateway_ports.at(1));
    report_stalls(l, w);
    w.run_for(k_step, "co-located");
    // Node 4 is data only: no client role.
    evacuate_and_back(l, w, "data,segments", [&] {
        // While voter 1 holds nothing, a front end with no replica serves
        // in its place.
        l.start_front_end("gateway,front_end", {1, 2});
        w.move_to(l.front_end_port);
        w.run_for(k_step, "a front end in voter 1's place");
        w.move_to(l.gateway_ports.at(2));
        l.front_end.reset();
    });
    w.verify(l.gateway_ports.at(0));
}

BOOST_AUTO_TEST_CASE(the_change_log_moves_to_a_volume_and_back_by_replica_replacement) {
    layers l(true);
    for (int i = 0; i < 3; ++i) {
        l.start_data(i);
    }
    create_orders(l.gateway_ports.at(1));
    workload w(l.gateway_ports.at(1));
    report_stalls(l, w);
    w.run_for(k_step, "change logs local");
    // Node 4 lacks the segments role, so its change log is on a volume:
    // voter 1's replicas, change log local, are replaced by ones on a
    // volume, then the other way.
    evacuate_and_back(l, w, "gateway,front_end,data", [&] {
        BOOST_TEST(
            l.data.at(3)->wait_for_log("change log on volume dynamodb-4", std::chrono::seconds{1}));
        std::size_t volumes = 0;
        for (const auto& s : l.segments) {
            volumes += s->volumes().size();
        }
        BOOST_TEST(volumes == 1U);
    });
    w.verify(l.gateway_ports.at(0));
}

BOOST_AUTO_TEST_CASE(the_whole_path_to_four_ways_and_back_reversing_half_way) {
    layers l(true);
    for (int i = 0; i < 3; ++i) {
        l.start_data(i);
    }
    create_orders(l.gateway_ports.at(1));
    workload w(l.gateway_ports.at(1));
    report_stalls(l, w);
    w.run_for(k_step, "co-located");
    const auto gateway_over = [&](const std::vector<std::uint16_t>& front_ends) {
        // Clients wait on a voter while the gateway restarts with its new
        // front ends.
        w.move_to(l.gateway_ports.at(2));
        l.gateway.reset();
        l.start_gateway(front_ends);
        w.move_to(l.gateway_port);
    };
    const auto voter_front_ends =
        std::vector<std::uint16_t>{l.gateway_ports.at(1), l.gateway_ports.at(2)};
    const auto split_front_end = [&] {
        l.start_front_end("front_end", {1, 2});
        gateway_over({l.front_end_port});
        w.run_for(k_step, "front end split off");
    };
    const auto fold_front_end = [&] {
        gateway_over(voter_front_ends);
        l.front_end.reset();
        w.run_for(k_step, "front end folded back");
    };

    // 1. The gateway on its own.
    l.start_gateway(voter_front_ends);
    w.move_to(l.gateway_port);
    w.run_for(k_step, "gateway split off");
    // 2. The front end on its own, behind it.
    split_front_end();
    // Stop half way and go back a step, then forward again.
    fold_front_end();
    split_front_end();
    // 3. The segment layer: voters 2 and 3 move their change logs onto
    //    volumes in place.
    for (int i = 1; i < 3; ++i) {
        (void)l.store_move(i,
                           R"({"to":"volume","segment_node":")" + std::to_string(21 + i) + R"("})");
        w.run_for(k_step, "voter " + layers::id(i) + "'s change log on a volume");
    }
    // 4. The data layer: voter 1's replicas move to node 4, data only with
    //    its change log on a volume. Four ways: gateway, front end, data
    //    nodes, segment nodes. And all the way back.
    evacuate_and_back(l, w, "data", [&] {
        w.run_for(k_step, "four ways");
        BOOST_TEST(
            l.data.at(3)->wait_for_log("change log on volume dynamodb-4", std::chrono::seconds{1}));
    });
    for (int i = 1; i < 3; ++i) {
        (void)l.store_move(i, R"({"to":"local"})");
        w.run_for(k_step, "voter " + layers::id(i) + "'s change log local again");
    }
    fold_front_end();
    w.move_to(l.gateway_ports.at(0));
    l.gateway.reset();
    w.run_for(k_step, "co-located again");
    w.verify(l.gateway_ports.at(0));
}
