// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Kinesis cluster in containers (.kiro/specs/kinesis-compatible-streams/
// task 7, Requirements 9.1-9.4 and 17.3). services/kinesis/tests/docker/
// compose.yml starts three gateway nodes, kin-1..kin-3, addressed by
// service name only, and two clients in the `clients` profile. Under
// whichever runtime the harness selects (Docker or rootless Podman) the case
// shows that:
//
//   * the AWS CLI v2 creates a stream through one node, sees it ACTIVE
//     through the others, writes through a third, and reads its records back
//     with an iterator issued by one node and spent on another;
//   * boto3 writes 500 records through one node and a polling consumer
//     reads all of them, once each and in sequence order per shard, with
//     each page from the next node;
//   * the aws-sdk-cpp client does the same with 300 records, and boto3
//     reads what it wrote;
//   * with one node stopped the other two keep taking writes and serving
//     reads, and the stopped node catches up when it starts again and
//     serves every record itself;
//   * kin-fe, a front end without the data role (kinesis-independent-layers
//     task 7), serves the same streams over the data nodes' data-layer API:
//     it reads what the data nodes took, creates a stream and takes writes
//     the data nodes then serve, with iterators valid on either side;
//   * kin-gw, a gateway without a front end (task 8), hands the same calls
//     to kin-fe and kin-1 by affinity: it reads what the others took, with
//     pages alternating between it and a data node, and creates and writes
//     a stream the data nodes then serve.
//
// A second case (task 9, Requirement 15) runs three unmodified KCL 2.x
// workers (the `kcl` profile) with their leases on the cluster, one worker
// per node, and kills each node in turn with SIGKILL while they renew, so
// the lease group's leader is killed whichever node holds it. Every record
// is processed, and no shard is processed by two workers at once for longer
// than the failover time.
//
// Another (task 13, Requirement 13) runs two KCL 2.x workers in enhanced
// fan-out mode (the `kcl-efo` profile), which register a consumer and
// subscribe to shards over HTTP/2 with prior knowledge. One node is killed
// while they read: every record written before, during and after is
// processed.
//
// A KPL case (task 17, Requirement 17.2) writes 500 user records through
// KPL with aggregation on, behind a TLS front (KPL speaks HTTPS only), and
// a KCL 2.x worker on another node must deaggregate every one of them.
//
// A Flink case (task 17) runs a Flink 1.20 job whose AWS connector source
// and sink copy one stream into another, records written before and during
// the job alike.
//
// A chaos case (task 17, Requirement 17.3) kills every node in turn while
// a producer writes with PutRecords and a fan-out consumer follows the
// stream: every record arrives, in order under each key, pushed and
// polled.
//
// A third case (task 11, Requirement 10) reshards a stream three times
// (UpdateShardCount, SplitShard, MergeShards), each call through one node
// while another is killed with SIGKILL, and a producer writes straight
// through, one record at a time over eight partition keys. The catalog and
// the shards live in different Raft groups (KYTHIRA_SHARD_CUTS), so each
// reshard is a cross-group transaction, and in turn the leader of each is
// killed. A reshard the kill interrupts is finished by the maintenance
// pass. Read in lineage order, parents before children, every record is
// there and each key's records are in the order they were written.
//
// A lease-backend case (task 16, Requirement 15.3) runs KCL 2.x and 3.x
// with their leases in DynamoDB tables (the `leases` profile): on Kythira's
// own DynamoDB, a dynamodb_gateway_node from the node image, and on
// DynamoDB Local. Four applications read one stream; each processes every
// record, and after a restart carries on from its checkpoints.
//
// A differential case (task 17, Requirement 17.1) runs a seeded operation
// mix against two nodes and checks they answer alike, then replays the
// checked-in AWS Kinesis recordings (tests/differential/recordings/) against
// a third and checks the cluster answers as AWS did.
//
// The tiering case (task 17, Requirement 11.3) recreates the nodes with
// tiering to an in-memory S3 mock (the `s3` profile) five seconds after a
// segment's last record. A producer writes while every node is killed in
// turn, with uploads slowed and the first six failing, so leaders die with
// uploads in flight and the pass must retry. Every injected failure fires,
// segments reach the store, and a reader through every node gets every
// record back, in order under each key, from tiered segments.
//
// The last case (task 19, Requirement 18.2) recreates the nodes once more
// to deliver channels to the same mock, five seconds after a batch's first
// record, and writes through a channel while every node is killed in turn:
// every record reaches the bucket, in order under each key within a shard.
// A second channel on the stream is encrypted (Requirement 18.4) with the
// nodes on the local key provider: every one of its objects is sealed, and
// opened with the passphrase they hold the same records in the same order.
//
// The tables case (task 19, Requirement 18.3) starts the Apache Iceberg REST
// catalog fixture (the `tables` profile) over the same mock, recreates the
// nodes to commit to it, and writes JSON records through an S3 Tables channel
// while every node is killed in turn: pyiceberg reads every record back as a
// row, and no batch was committed twice or overlaps another in its shard.
//
// The migration case (kinesis-independent-layers task 14, Requirements
// 11.1-11.7) goes the whole way from every role on kin-1..kin-3 to the
// four-way split and back under a KPL producer and two KCL 2.x workers (the
// `migration` profile): the gateway apart (kin-gw killed), the front end
// apart (kin-fe killed), kin-1's replicas evacuated to kin-4, a data-only
// node that joins, and kin-1 restarted without data (kin-2 killed), kin-3's
// segments moved in place to a segment node's volume (that segment node
// killed), then each step undone. Every KPL record is processed, and no
// shard by two workers at once past the failover time.
//
// The replacement case (kinesis-independent-layers task 10, Requirements
// 9.4, 9.5 and 13.4) runs kin-1..kin-3 without `segments` over four segment
// nodes, so each keeps its record segments on a volume. The segment node
// holding the volume of the data node that leads the most groups is killed
// for good while a producer writes through the other two: the writes keep
// committing (the node whose volume is gone hands its leadership over),
// the catalog moves the volume to the spare segment node at the next
// epoch, and the node, restarted as an operator would once it reports the
// move, opens the new volume and restores into it. With another data node
// then stopped, the restored node and the third serve every record
// written, before, during and after, in order under each key, and take
// new writes.

// The four-way split case (kinesis-independent-layers task 15,
// Requirements 12.3, 15.2 and 15.5) runs the last layout of the migration
// as a cluster of its own: kin-1..kin-3 with only `data`, their segments on
// three segment nodes, kin-fe the only front end and kin-gw the only
// gateway clients use. The AWS CLI, boto3 and aws-sdk-cpp create, write
// and read through kin-gw and kin-fe; KPL aggregates through kin-gw and
// KCL 2.x (leases on the cluster) and 3.x (leases in Kythira's DynamoDB)
// read every user record back through it; and the differential suite
// checks kin-gw and kin-fe answer alike and that kin-gw answers the AWS
// recordings as AWS did.

#define BOOST_TEST_MODULE kinesis_node_scenario_test
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <boost/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
namespace os = docker_chaos::os;

namespace {

// keys.txt beside compose.yml.
constexpr const char* k_admin_id = "AKIDKINESISADMIN001";
constexpr const char* k_admin_secret = "kinesis-scenario-admin-secret";
constexpr const char* k_client_id = "AKIDKINESISCLIENT01";
constexpr const char* k_client_secret = "kinesis-scenario-client-secret";

std::string compose_file() {
    const char* env = std::getenv("KYTHIRA_KINESIS_COMPOSE_FILE");
    if ((env != nullptr) && (*env != 0)) {
        return env;
    }
    return "services/kinesis/tests/docker/compose.yml";
}

std::vector<std::string> compose_cmd(const std::vector<std::string>& args) {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file()});
    cmd.insert(cmd.end(), args.begin(), args.end());
    return cmd;
}

std::string service(int n) {
    return "kin-" + std::to_string(n);
}

std::string endpoint(int n) {
    return "http://" + service(n) + ":4567";
}

/// kin-fe: the front end without the data role.
const std::string k_front_end_endpoint = "http://kin-fe:4567";
/// kin-gw: the gateway without a front end.
const std::string k_gateway_endpoint = "http://kin-gw:4567";

/// The AWS CLI v2 against the endpoint `url`.
os::CmdResult aws_cli_at(const std::string& url, std::initializer_list<std::string> args,
                         const char* key_id = k_client_id, const char* secret = k_client_secret) {
    auto cmd = compose_cmd({"--profile", "clients", "run", "--rm", "-T", "-e",
                            std::string("AWS_ACCESS_KEY_ID=") + key_id, "-e",
                            std::string("AWS_SECRET_ACCESS_KEY=") + secret, "aws-cli",
                            "--endpoint-url", url, "--output", "json", "kinesis"});
    cmd.insert(cmd.end(), args);
    return os::real_exec(cmd);
}

/// The AWS CLI v2 against node `target`.
os::CmdResult aws_cli(int target, std::initializer_list<std::string> args,
                      const char* key_id = k_client_id, const char* secret = k_client_secret) {
    return aws_cli_at(endpoint(target), args, key_id, secret);
}

/// kinesis_e2e.py in the boto3 client.
os::CmdResult boto3(std::initializer_list<std::string> args, const char* key_id = k_client_id,
                    const char* secret = k_client_secret) {
    auto cmd = compose_cmd({"--profile", "clients", "run", "--rm", "-T", "-e",
                            std::string("AWS_ACCESS_KEY_ID=") + key_id, "-e",
                            std::string("AWS_SECRET_ACCESS_KEY=") + secret, "boto3"});
    cmd.insert(cmd.end(), args);
    return os::real_exec(cmd);
}

/// kinesis_sdk_cpp, the aws-sdk-cpp client (services/kinesis/docker/
/// kinesis_sdk_cpp/).
os::CmdResult sdk_cpp(std::initializer_list<std::string> args, const char* key_id = k_client_id,
                      const char* secret = k_client_secret) {
    auto cmd = compose_cmd({"--profile", "clients", "run", "--rm", "-T", "-e",
                            std::string("AWS_ACCESS_KEY_ID=") + key_id, "-e",
                            std::string("AWS_SECRET_ACCESS_KEY=") + secret, "sdk-cpp"});
    cmd.insert(cmd.end(), args);
    return os::real_exec(cmd);
}

/// tests/differential/kinesis_differential.py in the boto3 client image,
/// with the AWS recordings at /usr/local/share/kinesis-diff/ (task 17).
os::CmdResult differential(std::initializer_list<std::string> args) {
    auto cmd = compose_cmd({"--profile", "clients", "run", "--rm", "-T", "--entrypoint", "python3",
                            "-e", std::string("AWS_ACCESS_KEY_ID=") + k_admin_id, "-e",
                            std::string("AWS_SECRET_ACCESS_KEY=") + k_admin_secret, "boto3",
                            "/usr/local/bin/kinesis_differential.py"});
    cmd.insert(cmd.end(), args);
    return os::real_exec(cmd);
}

/// The last JSON object in `out` (compose can print pull or warning lines
/// around a client's output).
std::optional<boost::json::object> last_json(const std::string& out) {
    const auto last = out.rfind('}');
    if (last == std::string::npos) {
        return std::nullopt;
    }
    // Walk back to the brace that opens the object ending at `last`.
    int depth = 0;
    for (auto i = static_cast<std::ptrdiff_t>(last); i >= 0; --i) {
        const char c = out[static_cast<std::size_t>(i)];
        depth += c == '}' ? 1 : (c == '{' ? -1 : 0);
        if (depth == 0) {
            boost::system::error_code ec;
            auto v = boost::json::parse(
                out.substr(static_cast<std::size_t>(i), last - static_cast<std::size_t>(i) + 1),
                ec);
            if (ec || !v.is_object()) {
                return std::nullopt;
            }
            return v.as_object();
        }
    }
    return std::nullopt;
}

std::string text_at(const boost::json::object& o, std::initializer_list<const char*> path) {
    const boost::json::value* v = nullptr;
    const boost::json::object* at = &o;
    for (const auto* key : path) {
        v = at == nullptr ? nullptr : at->if_contains(key);
        if (v == nullptr) {
            return {};
        }
        at = v->is_object() ? &v->as_object() : nullptr;
    }
    return v != nullptr && v->is_string() ? std::string(v->as_string()) : std::string{};
}

/// Polls until `pred` holds or `timeout` passes.
bool eventually(const std::function<bool()>& pred, std::chrono::seconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(2s);
    }
    return pred();
}

std::string stream_status(int n, const std::string& stream) {
    auto r = aws_cli(n, {"describe-stream-summary", "--stream-name", stream});
    if (r.code != 0) {
        return {};
    }
    auto j = last_json(r.out);
    return j ? text_at(*j, {"StreamDescriptionSummary", "StreamStatus"}) : std::string{};
}

/// `compose logs` output without the lines a node repeats many times a
/// second while a peer catches up or is down (Raft retries, lag warnings,
/// replica creation races), which otherwise fill the tail and push out the
/// lines a failure needs. Each dropped kind is counted at the end.
std::string without_repeats(const std::string& out) {
    static const std::array<std::string_view, 4> k_noise = {
        "Retry attempt", "Follower is lagging significantly", "Lazy replica creation failed",
        "No snapshot available"};
    std::array<std::size_t, k_noise.size()> dropped{};
    std::string kept;
    std::istringstream in(out);
    for (std::string line; std::getline(in, line);) {
        const auto* hit = std::ranges::find_if(
            k_noise, [&](std::string_view n) { return line.find(n) != std::string::npos; });
        if (hit != k_noise.end()) {
            ++dropped[static_cast<std::size_t>(hit - k_noise.begin())];
            continue;
        }
        kept += line;
        kept += '\n';
    }
    for (std::size_t i = 0; i < k_noise.size(); ++i) {
        if (dropped[i] != 0) {
            kept += "(" + std::to_string(dropped[i]) + " lines with \"" + std::string(k_noise[i]) +
                    "\" left out)\n";
        }
    }
    return kept;
}

void dump_logs() {
    auto r = os::real_exec(compose_cmd({"logs", "--no-color", "--tail", "1500"}));
    std::cerr << "---- compose logs ----\n"
              << without_repeats(r.out) << "\n----------------------\n";
    // Services in profiles are left out above; the migration case's nodes
    // and workers are what its failures need.
    auto m = os::real_exec(compose_cmd({"--profile", "migration", "logs", "--no-color", "--tail",
                                        "1500", "kin-4", "kin-seg-1", "kin-seg-2", "kin-seg-3",
                                        "kin-seg-4", "kcl-mig-1", "kcl-mig-2"}));
    if (m.code == 0 && !m.out.empty()) {
        std::cerr << "---- migration logs ----\n"
                  << without_repeats(m.out) << "\n------------------------\n";
    }
}

struct stack_fixture {
    stack_fixture() {
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
        try {
            os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "kin-1", "kin-2", "kin-3",
                                                         "kin-fe", "kin-gw"}));
        } catch (...) {
            dump_logs();
            throw;
        }
    }
    ~stack_fixture() {
        os::try_exec(
            os::real_exec,
            compose_cmd(
                {"--profile", "clients",    "--profile", "kcl",       "--profile",       "kcl-efo",
                 "--profile", "s3",         "--profile", "tables",    "--profile",       "leases",
                 "--profile", "aws-leases", "--profile", "migration", "--profile",       "kpl",
                 "--profile", "split",      "down",      "-v",        "--remove-orphans"}));
    }
    stack_fixture(const stack_fixture&) = delete;
    stack_fixture& operator=(const stack_fixture&) = delete;
};

struct logs_on_failure {
    logs_on_failure() = default;
    ~logs_on_failure() {
        const auto& results = boost::unit_test::results_collector.results(
            boost::unit_test::framework::current_test_case().p_id);
        if (!results.passed() || std::getenv("KYTHIRA_KINESIS_KEEP_LOGS") != nullptr) {
            dump_logs();
        }
    }
    logs_on_failure(const logs_on_failure&) = delete;
    logs_on_failure& operator=(const logs_on_failure&) = delete;
};

// ---- KCL workers -----------------------------------------------------------

/// The failover time the workers run with (compose.yml's
/// KCL_FAILOVER_MILLIS).
constexpr std::int64_t k_failover_ms = 10'000;

/// One `EVENT <millis> <worker> <what> <shard> [<sequence> <data>]` line of
/// the sample consumer.
struct kcl_event {
    std::int64_t _ms = 0;
    std::string _worker;
    std::string _what;
    std::string _shard;
    std::string _data;
};

/// Every worker's events so far, in time order. Compose prefixes each line
/// with the service name unless told not to, and not every compose takes
/// --no-log-prefix, so the event is found by its marker.
std::vector<kcl_event> kcl_events(const std::vector<std::string>& args = {
                                      "--profile", "kcl", "logs", "--no-color", "kcl-1", "kcl-2",
                                      "kcl-3"}) {
    auto r = os::real_exec(compose_cmd(args));
    std::vector<kcl_event> out;
    std::istringstream lines(r.out);
    std::string line;
    while (std::getline(lines, line)) {
        const auto at = line.find("EVENT ");
        if (at == std::string::npos) {
            continue;
        }
        std::istringstream f(line.substr(at + 6));
        kcl_event e;
        std::string seq;
        if (!(f >> e._ms >> e._worker >> e._what >> e._shard)) {
            continue;
        }
        if (e._what == "record") {
            f >> seq >> e._data;
        }
        out.push_back(std::move(e));
    }
    std::stable_sort(out.begin(), out.end(),
                     [](const kcl_event& a, const kcl_event& b) { return a._ms < b._ms; });
    return out;
}

std::set<std::string> kcl_records(const std::vector<kcl_event>& events) {
    std::set<std::string> out;
    for (const auto& e : events) {
        if (e._what == "record") {
            out.insert(e._data);
        }
    }
    return out;
}

/// Shards processed by two workers at once for longer than the failover
/// time. A tenure is one worker's hold on one shard, from `init` to `lost`
/// or `ended`; two tenures of different workers overlap by the span their
/// first and last records share.
std::vector<std::string> double_ownership(const std::vector<kcl_event>& events) {
    struct tenure {
        std::string _worker;
        std::int64_t _first = -1;
        std::int64_t _last = -1;
    };
    std::map<std::string, std::vector<tenure>> by_shard;
    std::map<std::pair<std::string, std::string>, std::size_t> open;
    for (const auto& e : events) {
        auto& ts = by_shard[e._shard];
        const auto key = std::make_pair(e._worker, e._shard);
        if (e._what == "init") {
            open[key] = ts.size();
            ts.push_back({._worker = e._worker});
        } else if (e._what == "record") {
            if (!open.contains(key)) {
                open[key] = ts.size();
                ts.push_back({._worker = e._worker});
            }
            auto& t = ts[open[key]];
            if (t._first < 0) {
                t._first = e._ms;
            }
            t._last = e._ms;
        } else if (e._what == "lost" || e._what == "ended") {
            open.erase(key);
        }
    }
    std::vector<std::string> bad;
    for (const auto& [shard, ts] : by_shard) {
        for (std::size_t i = 0; i < ts.size(); ++i) {
            for (std::size_t j = i + 1; j < ts.size(); ++j) {
                const auto& a = ts[i];
                const auto& b = ts[j];
                if (a._worker == b._worker || a._first < 0 || b._first < 0) {
                    continue;
                }
                const auto overlap = std::min(a._last, b._last) - std::max(a._first, b._first);
                if (overlap > k_failover_ms) {
                    bad.push_back(shard + ": " + a._worker + " and " + b._worker + " for " +
                                  std::to_string(overlap) + " ms");
                }
            }
        }
    }
    return bad;
}

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(stack_fixture);

// One case on purpose: each step builds on the cluster state the last one
// left, and a fresh stack per step would triple the run for no new coverage.
BOOST_AUTO_TEST_CASE(sdks_against_a_cluster_by_service_name) {
    const logs_on_failure logs;

    // 1. Every node answers once the cluster has a leader: ListStreams is a
    //    replica read, CreateStream needs the catalog group's leader.
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered ListStreams");
    }
    BOOST_REQUIRE_MESSAGE(
        eventually(
            [] {
                auto r = aws_cli(2, {"create-stream", "--stream-name", "cli", "--shard-count", "2"},
                                 k_admin_id, k_admin_secret);
                return r.code == 0 || r.out.find("ResourceInUseException") != std::string::npos;
            },
            120s),
        "CreateStream through kin-2 never succeeded");

    // 2. The AWS CLI: ACTIVE everywhere, a write through kin-3, an iterator
    //    from kin-1 spent on kin-2.
    for (int n : {1, 3}) {
        BOOST_TEST(eventually([&] { return stream_status(n, "cli") == "ACTIVE"; }, 60s),
                   service(n) << " never saw the stream ACTIVE");
    }
    std::string shard;
    {
        auto r = aws_cli(3, {"put-record", "--stream-name", "cli", "--partition-key", "pk-cli",
                             "--data", "aGVsbG8gY2xp", "--cli-binary-format", "base64"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "put-record failed:\n" << r.out);
        auto j = last_json(r.out);
        BOOST_REQUIRE(j.has_value());
        shard = text_at(*j, {"ShardId"});
        BOOST_TEST(!text_at(*j, {"SequenceNumber"}).empty());
    }
    std::string iterator;
    {
        auto r = aws_cli(1, {"get-shard-iterator", "--stream-name", "cli", "--shard-id", shard,
                             "--shard-iterator-type", "TRIM_HORIZON"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "get-shard-iterator failed:\n" << r.out);
        auto j = last_json(r.out);
        BOOST_REQUIRE(j.has_value());
        iterator = text_at(*j, {"ShardIterator"});
        BOOST_REQUIRE(!iterator.empty());
    }
    BOOST_TEST(eventually(
                   [&] {
                       auto r = aws_cli(2, {"get-records", "--shard-iterator", iterator});
                       // The CLI prints Data base64-encoded: "hello cli".
                       return r.code == 0 && r.out.find("aGVsbG8gY2xp") != std::string::npos;
                   },
                   30s),
               "kin-2 never served the record through kin-1's iterator");
    {
        auto r = aws_cli(1, {"get-records", "--shard-iterator", "AAAA"});
        BOOST_TEST(r.code != 0);
        BOOST_TEST(r.out.find("InvalidArgumentException") != std::string::npos, r.out);
    }

    // 3. boto3: 500 records in through kin-1, all of them out across nodes.
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "py", "--shards", "3"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
    }
    {
        auto r = boto3({"produce", "--endpoint", endpoint(1), "--stream", "py", "--count", "500",
                        "--tag", "a"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 produce failed:\n" << r.out);
    }
    {
        auto r =
            boto3({"consume", "--endpoints", endpoint(1) + "," + endpoint(2) + "," + endpoint(3),
                   "--stream", "py", "--expect", "500"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 consume failed:\n" << r.out);
        BOOST_TEST(r.out.find("\"consumed\": 500") != std::string::npos, r.out);
    }

    // 3b. aws-sdk-cpp: 300 records in through kin-2 and out across every
    // node with the C++ SDK's own signing and JSON; boto3 reads the same
    // records, so what one SDK wrote another reads.
    {
        auto r = sdk_cpp({"create", "--endpoint", endpoint(2), "--stream", "cpp", "--shards", "2"},
                         k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "sdk-cpp create failed:\n" << r.out);
    }
    {
        auto r = sdk_cpp({"produce", "--endpoint", endpoint(2), "--stream", "cpp", "--count", "300",
                          "--tag", "c"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "sdk-cpp produce failed:\n" << r.out);
        BOOST_TEST(r.out.find("\"produced\": 300") != std::string::npos, r.out);
    }
    {
        auto r =
            sdk_cpp({"consume", "--endpoints", endpoint(3) + "," + endpoint(1) + "," + endpoint(2),
                     "--stream", "cpp", "--expect", "300"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "sdk-cpp consume failed:\n" << r.out);
        BOOST_TEST(r.out.find("\"consumed\": 300") != std::string::npos, r.out);
        auto b =
            boto3({"consume", "--endpoints", endpoint(1), "--stream", "cpp", "--expect", "300"});
        BOOST_REQUIRE_MESSAGE(b.code == 0, "boto3 could not read sdk-cpp's records:\n" << b.out);
    }

    // 4. One node down: the other two take writes and serve reads.
    os::checked_exec(os::real_exec, compose_cmd({"stop", "kin-1"}));
    {
        auto r = boto3({"produce", "--endpoint", endpoint(2), "--stream", "py", "--count", "100",
                        "--tag", "b"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "produce with kin-1 down failed:\n" << r.out);
        auto c = boto3({"consume", "--endpoints", endpoint(2) + "," + endpoint(3), "--stream", "py",
                        "--expect", "600"});
        BOOST_REQUIRE_MESSAGE(c.code == 0, "consume with kin-1 down failed:\n" << c.out);
    }

    // 5. kin-1 back: it catches up and serves every record itself.
    os::checked_exec(os::real_exec, compose_cmd({"start", "kin-1"}));
    BOOST_TEST(eventually(
                   [] {
                       auto c = boto3({"consume", "--endpoints", endpoint(1), "--stream", "py",
                                       "--expect", "600", "--timeout", "20"});
                       return c.code == 0;
                   },
                   120s),
               "kin-1 never served all 600 records after restarting");

    // 6. A front end without data (independent layers task 7): it reads
    //    every record the data nodes took, alternating pages with them, and
    //    what it creates and writes the data nodes serve.
    {
        auto c = boto3({"consume", "--endpoints", k_front_end_endpoint + "," + endpoint(1),
                        "--stream", "py", "--expect", "600"});
        BOOST_REQUIRE_MESSAGE(c.code == 0, "consume through kin-fe failed:\n" << c.out);
    }
    {
        auto r =
            boto3({"create", "--endpoint", k_front_end_endpoint, "--stream", "fe", "--shards", "2"},
                  k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "create through kin-fe failed:\n" << r.out);
        auto p = boto3({"produce", "--endpoint", k_front_end_endpoint, "--stream", "fe", "--count",
                        "200", "--tag", "f"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "produce through kin-fe failed:\n" << p.out);
        auto c = boto3({"consume", "--endpoints",
                        endpoint(2) + "," + k_front_end_endpoint + "," + endpoint(3), "--stream",
                        "fe", "--expect", "200"});
        BOOST_REQUIRE_MESSAGE(c.code == 0, "the data nodes did not serve kin-fe's writes:\n"
                                               << c.out);
    }

    // 7. A gateway without a front end (independent layers task 8): every
    //    call verified at kin-gw and executed on kin-fe or kin-1.
    {
        auto c = boto3({"consume", "--endpoints", k_gateway_endpoint + "," + endpoint(2),
                        "--stream", "py", "--expect", "600"});
        BOOST_REQUIRE_MESSAGE(c.code == 0, "consume through kin-gw failed:\n" << c.out);
        auto r =
            boto3({"create", "--endpoint", k_gateway_endpoint, "--stream", "gw", "--shards", "2"},
                  k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "create through kin-gw failed:\n" << r.out);
        auto p = boto3({"produce", "--endpoint", k_gateway_endpoint, "--stream", "gw", "--count",
                        "200", "--tag", "g"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "produce through kin-gw failed:\n" << p.out);
        auto d = boto3({"consume", "--endpoints",
                        endpoint(3) + "," + k_gateway_endpoint + "," + endpoint(1), "--stream",
                        "gw", "--expect", "200"});
        BOOST_REQUIRE_MESSAGE(d.code == 0, "the data nodes did not serve kin-gw's writes:\n"
                                               << d.out);
    }
}

// Task 9: KCL 2.x on the native lease layer, through a kill of every node.
BOOST_AUTO_TEST_CASE(kcl_workers_keep_one_owner_per_shard_through_node_kills) {
    const logs_on_failure logs;
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered ListStreams");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "kcl", "--shards", "4"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
        auto p = boto3({"produce", "--endpoint", endpoint(1), "--stream", "kcl", "--count", "200",
                        "--tag", "k0"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    std::set<std::string> expected;
    const auto expect = [&expected](const std::string& tag, int count) {
        for (int i = 0; i < count; ++i) {
            expected.insert(tag + "-" + std::to_string(i));
        }
    };
    expect("k0", 200);
    const auto all_seen = [&expected] {
        const auto seen = kcl_records(kcl_events());
        return std::includes(seen.begin(), seen.end(), expected.begin(), expected.end());
    };

    os::checked_exec(os::real_exec,
                     compose_cmd({"--profile", "kcl", "up", "-d", "kcl-1", "kcl-2", "kcl-3"}));
    BOOST_REQUIRE_MESSAGE(eventually(all_seen, 180s),
                          "the KCL workers never processed the first 200 records");

    // Kill each node in turn while the workers renew every few seconds: one
    // of the three is the lease group's leader. Write through a live node
    // while it is down, and let the leases fail over before it returns.
    for (int n : {1, 2, 3}) {
        os::checked_exec(os::real_exec, compose_cmd({"kill", service(n)}));
        const int live = (n % 3) + 1;
        const std::string tag = "k" + std::to_string(n);
        BOOST_REQUIRE_MESSAGE(
            eventually(
                [&] {
                    return boto3({"produce", "--endpoint", endpoint(live), "--stream", "kcl",
                                  "--count", "100", "--tag", tag})
                               .code == 0;
                },
                120s),
            "produce with " << service(n) << " killed never succeeded");
        expect(tag, 100);
        std::this_thread::sleep_for(std::chrono::milliseconds(k_failover_ms + 5'000));
        os::checked_exec(os::real_exec, compose_cmd({"start", service(n)}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered after restarting");
    }

    BOOST_TEST(eventually(all_seen, 240s), "the KCL workers never processed all 500 records");
    const auto events = kcl_events();
    const auto seen = kcl_records(events);
    std::vector<std::string> missing;
    std::set_difference(expected.begin(), expected.end(), seen.begin(), seen.end(),
                        std::back_inserter(missing));
    BOOST_TEST(missing.empty(), missing.size() << " records never processed, first "
                                               << (missing.empty() ? "" : missing.front()));
    std::set<std::string> workers;
    for (const auto& e : events) {
        if (e._what == "record") {
            workers.insert(e._worker);
        }
    }
    BOOST_TEST(workers.size() >= 2U, "only " << workers.size() << " worker processed records");
    for (const auto& b : double_ownership(events)) {
        BOOST_ERROR("shard processed by two workers past the failover time: " << b);
    }
}

// Task 13: KCL 2.x in enhanced fan-out mode, subscribing over HTTP/2,
// through a kill of the node one worker subscribes through.
BOOST_AUTO_TEST_CASE(kcl_fan_out_workers_read_every_record_through_a_node_kill) {
    const logs_on_failure logs;
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered ListStreams");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "efo", "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
        auto p = boto3({"produce", "--endpoint", endpoint(1), "--stream", "efo", "--count", "100",
                        "--tag", "e0"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    const std::vector<std::string> logs_args{"--profile",  "kcl-efo",   "logs",
                                             "--no-color", "kcl-efo-1", "kcl-efo-2"};
    std::set<std::string> expected;
    const auto expect = [&expected](const std::string& tag, int count) {
        for (int i = 0; i < count; ++i) {
            expected.insert(tag + "-" + std::to_string(i));
        }
    };
    expect("e0", 100);
    const auto all_seen = [&] {
        const auto seen = kcl_records(kcl_events(logs_args));
        return std::includes(seen.begin(), seen.end(), expected.begin(), expected.end());
    };

    os::checked_exec(os::real_exec,
                     compose_cmd({"--profile", "kcl-efo", "up", "-d", "kcl-efo-1", "kcl-efo-2"}));
    BOOST_REQUIRE_MESSAGE(eventually(all_seen, 180s),
                          "the fan-out workers never processed the first 100 records");

    // kcl-efo-1 subscribes through kin-1: with it killed, that worker's
    // subscriptions end and its leases fail over to the other worker, which
    // subscribes through kin-2.
    os::checked_exec(os::real_exec, compose_cmd({"kill", service(1)}));
    BOOST_REQUIRE_MESSAGE(eventually(
                              [&] {
                                  return boto3({"produce", "--endpoint", endpoint(2), "--stream",
                                                "efo", "--count", "100", "--tag", "e1"})
                                             .code == 0;
                              },
                              120s),
                          "produce with kin-1 killed never succeeded");
    expect("e1", 100);
    BOOST_TEST(eventually(all_seen, 240s),
               "the fan-out workers never processed the records written with kin-1 killed");
    os::checked_exec(os::real_exec, compose_cmd({"start", service(1)}));
    BOOST_REQUIRE_MESSAGE(eventually([&] { return aws_cli(1, {"list-streams"}).code == 0; }, 120s),
                          service(1) << " never answered after restarting");
    {
        auto p = boto3({"produce", "--endpoint", endpoint(1), "--stream", "efo", "--count", "100",
                        "--tag", "e2"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    expect("e2", 100);
    BOOST_TEST(eventually(all_seen, 240s), "the fan-out workers never processed all 300 records");

    const auto seen = kcl_records(kcl_events(logs_args));
    std::vector<std::string> missing;
    std::set_difference(expected.begin(), expected.end(), seen.begin(), seen.end(),
                        std::back_inserter(missing));
    BOOST_TEST(missing.empty(), missing.size() << " records never processed, first "
                                               << (missing.empty() ? "" : missing.front()));
    // The consumer is registered once, under the application's name.
    const auto consumers = aws_cli(2, {"list-stream-consumers", "--stream-arn",
                                       "arn:aws:kinesis:us-east-1:111122223333:stream/efo"});
    BOOST_TEST(consumers.out.find("efo-app") != std::string::npos, consumers.out);
}

// Task 17: every node killed in turn while a producer writes with
// PutRecords and a fan-out consumer follows both shards. No acknowledged
// record is lost, and each key's records arrive in order, both pushed
// and polled.
BOOST_AUTO_TEST_CASE(put_records_and_fan_out_survive_leader_kills) {
    const logs_on_failure logs;
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered ListStreams");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "cx", "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
    }
    const std::string all = endpoint(1) + "," + endpoint(2) + "," + endpoint(3);
    constexpr int k_records = 6000;
    const auto count = std::to_string(k_records);
    os::CmdResult pushed;
    std::thread consumer([&] {
        // The admin key: RegisterStreamConsumer is outside the static-key
        // read-write role (doc/fan-out.md).
        pushed = boto3({"fan-out-consume", "--endpoints", all, "--stream", "cx", "--count", count,
                        "--keys", "8", "--tag", "x", "--timeout", "600"},
                       k_admin_id, k_admin_secret);
    });
    std::this_thread::sleep_for(3s);
    os::CmdResult produced;
    std::thread producer([&] {
        produced = boto3({"batch-produce", "--endpoints", all, "--stream", "cx", "--count", count,
                          "--keys", "8", "--tag", "x", "--timeout", "600"});
    });
    // One group leads the catalog and another the shards (KYTHIRA_SHARD_CUTS),
    // so killing each node in turn kills every leader at least once.
    for (int n : {1, 2, 3}) {
        std::this_thread::sleep_for(3s);
        os::checked_exec(os::real_exec, compose_cmd({"kill", service(n)}));
        std::this_thread::sleep_for(std::chrono::milliseconds(k_failover_ms));
        os::checked_exec(os::real_exec, compose_cmd({"start", service(n)}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered after restarting");
    }
    producer.join();
    consumer.join();
    BOOST_REQUIRE_MESSAGE(produced.code == 0, "batch-produce failed:\n" << produced.out);
    BOOST_TEST(pushed.code == 0, "fan-out-consume failed:\n" << pushed.out);
    BOOST_TEST(pushed.out.find("\"consumed\": " + count) != std::string::npos, pushed.out);
    auto c = boto3({"lineage-consume", "--endpoints", all, "--stream", "cx", "--count", count,
                    "--keys", "8", "--tag", "x", "--timeout", "180"});
    BOOST_TEST(c.code == 0, "lineage-consume failed:\n" << c.out);
    BOOST_TEST(c.out.find("\"consumed\": " + count) != std::string::npos, c.out);
}

// Task 11: resharding with a node killed in the middle of each reshard.
BOOST_AUTO_TEST_CASE(reshards_survive_a_node_kill_with_no_lost_or_reordered_records) {
    const logs_on_failure logs;
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered ListStreams");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "rs", "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
    }
    const std::string all = endpoint(1) + "," + endpoint(2) + "," + endpoint(3);
    constexpr int k_records = 600;
    os::CmdResult produced;
    std::thread producer([&] {
        produced = boto3({"ordered-produce", "--endpoints", all, "--stream", "rs", "--count",
                          std::to_string(k_records), "--keys", "8", "--tag", "r"});
    });

    // Each reshard goes through `via` while `victim` is killed as the call
    // starts (a reshard on a settled cluster takes well under a second, so
    // a later kill would miss it). Whatever the call answers, the stream must
    // be ACTIVE again once the kill's reshard is finished, by the call or by
    // the maintenance pass. A call refused outright (InternalFailure while a
    // killed leader's group elects a new one, or ResourceInUse while an
    // interrupted reshard is still being finished) changed nothing, so it is
    // made again, as a client would, until the stream has the target count:
    // each reshard happens exactly once, kill or no kill.
    const auto open_shards = [&](int n) -> std::int64_t {
        auto r = aws_cli(n, {"describe-stream-summary", "--stream-name", "rs"});
        auto j = r.code == 0 ? last_json(r.out) : std::nullopt;
        if (!j) {
            return -1;
        }
        const auto* d = j->if_contains("StreamDescriptionSummary");
        const auto* v =
            d != nullptr && d->is_object() ? d->as_object().if_contains("OpenShardCount") : nullptr;
        return v != nullptr && v->is_int64() ? v->as_int64() : -1;
    };
    const auto reshard_with_kill = [&](int via, int victim, int target) {
        const std::vector<std::string> call = {
            "update-shard-count",   "--stream-name",        "rs",
            "--target-shard-count", std::to_string(target), "--scaling-type",
            "UNIFORM_SCALING"};
        const auto update = [&] {
            auto cmd =
                compose_cmd({"--profile", "clients", "run", "--rm", "-T", "-e",
                             std::string("AWS_ACCESS_KEY_ID=") + k_admin_id, "-e",
                             std::string("AWS_SECRET_ACCESS_KEY=") + k_admin_secret, "aws-cli",
                             "--endpoint-url", endpoint(via), "--output", "json", "kinesis"});
            cmd.insert(cmd.end(), call.begin(), call.end());
            return os::real_exec(cmd);
        };
        os::CmdResult answer;
        std::thread caller([&] { answer = update(); });
        std::this_thread::sleep_for(20ms);
        os::checked_exec(os::real_exec, compose_cmd({"kill", service(victim)}));
        caller.join();
        BOOST_TEST_MESSAGE("reshard through " << service(via) << " with " << service(victim)
                                              << " killed: exit " << answer.code << "\n"
                                              << answer.out);
        BOOST_TEST(eventually([&] { return stream_status(via, "rs") == "ACTIVE"; }, 240s),
                   "the stream never returned to ACTIVE after killing " << service(victim));
        os::checked_exec(os::real_exec, compose_cmd({"start", service(victim)}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(victim, {"list-streams"}).code == 0; }, 120s),
            service(victim) << " never answered after restarting");
        BOOST_TEST(eventually(
                       [&] {
                           if (stream_status(via, "rs") != "ACTIVE") {
                               return false;
                           }
                           if (open_shards(via) == target) {
                               return true;
                           }
                           auto again = update();
                           BOOST_TEST_MESSAGE("reshard to " << target << " again through "
                                                            << service(via) << ": exit "
                                                            << again.code << "\n"
                                                            << again.out);
                           return false;
                       },
                       300s),
                   "the stream never reached " << target << " open shards");
    };
    std::this_thread::sleep_for(2s);
    reshard_with_kill(2, 1, 4);
    reshard_with_kill(3, 2, 2);
    reshard_with_kill(1, 3, 3);
    producer.join();
    BOOST_REQUIRE_MESSAGE(produced.code == 0, "ordered-produce failed:\n" << produced.out);

    // Each reshard waited only for its `via` node. lineage-consume reads
    // through every node in turn, and each node answers from its own
    // replica, so a node still catching up (the victim of the last kill
    // replays its log after its restart) would refuse a child shard that
    // node 1 just listed. Wait for every replica to show the final table.
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return stream_status(n, "rs") == "ACTIVE" && open_shards(n) == 3; },
                       120s),
            service(n) << " never showed the stream ACTIVE with 3 open shards");
    }

    // Lineage: some shards closed with an ending sequence number, children
    // naming their parents.
    {
        auto r = aws_cli(1, {"list-shards", "--stream-name", "rs"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "list-shards failed:\n" << r.out);
        BOOST_TEST(r.out.find("EndingSequenceNumber") != std::string::npos, r.out);
        BOOST_TEST(r.out.find("ParentShardId") != std::string::npos, r.out);
    }
    auto c = boto3({"lineage-consume", "--endpoints", all, "--stream", "rs", "--count",
                    std::to_string(k_records), "--keys", "8", "--tag", "r", "--timeout", "180"});
    BOOST_TEST(c.code == 0, "lineage-consume failed:\n" << c.out);
    BOOST_TEST(c.out.find("\"consumed\": " + std::to_string(k_records)) != std::string::npos,
               c.out);
}

// Task 16: KCL 2.x and 3.x with their leases in DynamoDB tables instead
// of the Kythira lease API, on Kythira's own DynamoDB (`ddb-leases`) and
// on DynamoDB Local (`ddb-local`), four applications reading one stream
// at once. Each must process every record; then every worker restarts and
// must carry on from the checkpoints its lease table kept, reading the
// next records and none of the first ones again.
BOOST_AUTO_TEST_CASE(kcl_2_and_3_keep_their_leases_in_dynamodb) {
    const logs_on_failure logs;
    BOOST_REQUIRE_MESSAGE(eventually([&] { return aws_cli(1, {"list-streams"}).code == 0; }, 120s),
                          service(1) << " never answered ListStreams");
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "leases", "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
        auto p = boto3({"produce", "--endpoint", endpoint(1), "--stream", "leases", "--count",
                        "100", "--tag", "d0"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    std::vector<std::string> workers{"kcl2-kythira-ddb", "kcl3-kythira-ddb", "kcl2-ddb-local",
                                     "kcl3-ddb-local"};
    // With KINESIS_SCENARIO_AWS_LEASES=1 two more applications keep their
    // leases in AWS DynamoDB (compose.yml's aws-leases profile). That is
    // real AWS spend, so it is never on by default; the tables it leaves
    // are named by KINESIS_SCENARIO_AWS_RUN and deleted by whoever ran it.
    const char* aws = std::getenv("KINESIS_SCENARIO_AWS_LEASES");
    const bool on_aws = aws != nullptr && std::string_view(aws) == "1";
    std::vector<std::string> profiles{"--profile", "leases"};
    if (on_aws) {
        workers.insert(workers.end(), {"kcl2-aws-ddb", "kcl3-aws-ddb"});
        profiles.insert(profiles.end(), {"--profile", "aws-leases"});
    }
    const auto with_profiles = [&](std::initializer_list<std::string> rest) {
        auto args = profiles;
        args.insert(args.end(), rest);
        return args;
    };
    const auto events_of = [&](const std::string& worker) {
        return kcl_events(with_profiles({"logs", "--no-color", worker}));
    };
    const auto tagged = [](const std::string& tag) {
        std::set<std::string> out;
        for (int i = 0; i < 100; ++i) {
            out.insert(tag + "-" + std::to_string(i));
        }
        return out;
    };
    const auto all_read = [&](const std::string& worker, const std::set<std::string>& want) {
        const auto seen = kcl_records(events_of(worker));
        return std::includes(seen.begin(), seen.end(), want.begin(), want.end());
    };

    auto up = with_profiles({"up", "-d", "ddb-leases", "ddb-local"});
    up.insert(up.end(), workers.begin(), workers.end());
    os::checked_exec(os::real_exec, compose_cmd(up));
    // KCL 3.x adds a GSI to its lease table and waits for it to be ACTIVE
    // before it takes a lease. AWS took about 16 minutes to build it on an
    // empty on-demand table, so the first records get far longer on AWS.
    const auto first_limit = on_aws ? std::chrono::seconds(2700) : std::chrono::seconds(300);
    for (const auto& w : workers) {
        BOOST_TEST(eventually([&] { return all_read(w, tagged("d0")); }, first_limit),
                   w << " never processed the first 100 records");
    }
    {
        auto p = boto3({"produce", "--endpoint", endpoint(2), "--stream", "leases", "--count",
                        "100", "--tag", "d1"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    for (const auto& w : workers) {
        BOOST_TEST(eventually([&] { return all_read(w, tagged("d1")); }, 180s),
                   w << " never processed the second 100 records");
    }

    // Restart every worker. Each finds its leases and checkpoints in its
    // table, so it reads on from there: d2, and nothing of d0, which was
    // checkpointed long before. (KCL is at-least-once, so the last batch
    // before a restart may come again; d0 is far behind that.)
    const auto restarted_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
    auto restart = with_profiles({"restart"});
    restart.insert(restart.end(), workers.begin(), workers.end());
    os::checked_exec(os::real_exec, compose_cmd(restart));
    {
        auto p = boto3({"produce", "--endpoint", endpoint(3), "--stream", "leases", "--count",
                        "100", "--tag", "d2"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    for (const auto& w : workers) {
        BOOST_TEST(eventually([&] { return all_read(w, tagged("d2")); }, 300s),
                   w << " never processed the records written after its restart");
        std::size_t again = 0;
        for (const auto& e : events_of(w)) {
            if (e._what == "record" && e._ms >= restarted_ms && e._data.starts_with("d0-")) {
                ++again;
            }
        }
        BOOST_TEST(again == 0U, w << " read " << again
                                  << " of the first records again after restarting: its "
                                     "checkpoints were not kept");
    }
}

// Task 17: KPL conformance. KPL resolves the stream ARN with STS
// GetCallerIdentity on the node, aggregates user records into Kinesis
// records (protobuf behind the KPL magic) and sends them with PutRecords
// over TLS; a KCL worker on another node deaggregates them. Every user
// record must come out, and fewer Kinesis records than user records must
// have gone in, or KPL did not aggregate and the case proves nothing about
// deaggregation.
BOOST_AUTO_TEST_CASE(kpl_aggregated_records_are_read_back_by_kcl) {
    const logs_on_failure logs;
    BOOST_REQUIRE_MESSAGE(eventually([&] { return aws_cli(2, {"list-streams"}).code == 0; }, 120s),
                          service(2) << " never answered ListStreams");
    {
        auto r = boto3({"create", "--endpoint", endpoint(2), "--stream", "kpl", "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
    }
    constexpr int k_count = 500;
    {
        auto r = os::real_exec(
            compose_cmd({"--profile", "clients", "run", "--rm", "-T", "kpl", service(2) + ":4567",
                         "kpl", std::to_string(k_count), "kpl"}));
        BOOST_REQUIRE_MESSAGE(r.code == 0, "KPL failed:\n" << r.out);
        const auto out = last_json(r.out);
        BOOST_REQUIRE_MESSAGE(out.has_value(), "no JSON from KPL:\n" << r.out);
        BOOST_TEST(out->at("produced").as_int64() == k_count, r.out);
        const auto records = out->at("kinesis_records").as_int64();
        BOOST_TEST(records < k_count / 2, "KPL sent " << records << " Kinesis records for "
                                                      << k_count
                                                      << " user records: it did not aggregate");
    }
    std::set<std::string> expected;
    for (int i = 0; i < k_count; ++i) {
        expected.insert("kpl-" + std::to_string(i));
    }
    const auto events = [] {
        return kcl_events({"--profile", "kpl", "logs", "--no-color", "kcl-kpl"});
    };
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "kpl", "up", "-d", "kcl-kpl"}));
    const auto all_seen = [&] {
        const auto seen = kcl_records(events());
        return std::includes(seen.begin(), seen.end(), expected.begin(), expected.end());
    };
    BOOST_TEST(eventually(all_seen, 240s), "KCL never read every KPL user record");
    const auto seen = kcl_records(events());
    std::vector<std::string> missing;
    std::set_difference(expected.begin(), expected.end(), seen.begin(), seen.end(),
                        std::back_inserter(missing));
    BOOST_TEST(missing.empty(), missing.size() << " KPL records never read, first "
                                               << (missing.empty() ? "" : missing.front()));
    os::real_exec(compose_cmd({"--profile", "kpl", "stop", "kcl-kpl"}));
}

// Task 17: the Flink connector. A Flink 1.20 job (the `flink` profile)
// reads flink-in with the AWS connector's KinesisStreamsSource, which names
// its stream by ARN and polls from the trim horizon, and writes every record
// to flink-out with its KinesisStreamsSink. Records written before the job
// starts and while it runs must all come out, once each.
BOOST_AUTO_TEST_CASE(flink_source_and_sink_copy_every_record) {
    const logs_on_failure logs;
    BOOST_REQUIRE_MESSAGE(eventually([&] { return aws_cli(1, {"list-streams"}).code == 0; }, 120s),
                          service(1) << " never answered ListStreams");
    for (const char* stream : {"flink-in", "flink-out"}) {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", stream, "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create " << stream << " failed:\n" << r.out);
    }
    {
        auto p = boto3({"produce", "--endpoint", endpoint(2), "--stream", "flink-in", "--count",
                        "300", "--tag", "f0"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "flink", "up", "-d", "flink"}));
    {
        auto c = boto3({"consume", "--endpoints", endpoint(3), "--stream", "flink-out", "--expect",
                        "300", "--timeout", "240"});
        BOOST_REQUIRE_MESSAGE(c.code == 0, "the Flink job never copied the first 300 records:\n"
                                               << c.out);
    }
    {
        auto p = boto3({"produce", "--endpoint", endpoint(3), "--stream", "flink-in", "--count",
                        "200", "--tag", "f1"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce failed:\n" << p.out);
    }
    auto c = boto3({"consume", "--endpoints", endpoint(2) + "," + endpoint(1), "--stream",
                    "flink-out", "--expect", "500", "--timeout", "180"});
    BOOST_TEST(c.code == 0, "the Flink job never copied all 500 records:\n" << c.out);
    os::real_exec(compose_cmd({"--profile", "flink", "stop", "flink"}));
}

// Task 17 (Requirement 17.1): the operation mix gets the same answers from
// two different nodes, and the same answers AWS Kinesis gave when the
// checked-in recordings were made. Runs before the tiering case, which
// recreates the nodes.
BOOST_AUTO_TEST_CASE(differential_replay_matches_the_aws_recordings) {
    const logs_on_failure logs;

    auto self = differential({"self-check", "--endpoints", endpoint(1) + "," + endpoint(3),
                              "--seed", "7", "--steps", "80"});
    BOOST_TEST(self.code == 0, "self-check across kin-1 and kin-3 failed:\n" << self.out);

    auto replay = differential({"compare", "--endpoint", endpoint(2), "--recording",
                                "/usr/local/share/kinesis-diff/", "--allow",
                                "/usr/local/share/kinesis-diff/allow.json"});
    BOOST_TEST(replay.code == 0, "replay of the AWS recordings failed:\n" << replay.out);
    BOOST_TEST_MESSAGE("differential replay:\n" << replay.out);

    // Task 19: the channel operations, every answer checked against the
    // botocore model the client image pins (no AWS recording yet).
    auto channels = differential({"channels", "--endpoint", endpoint(1)});
    BOOST_TEST(channels.code == 0, "channel model check failed:\n" << channels.out);
}

// Task 17: tiering through leader kills and S3 faults. Runs last, since it
// recreates the nodes with tiering on (the volumes, and so the cluster,
// survive the recreate).
BOOST_AUTO_TEST_CASE(tiered_segments_survive_leader_kills_and_s3_faults) {
    const logs_on_failure logs;
    const std::string control = "http://s3mock:9001";
    const auto s3 = [&](std::initializer_list<std::string> extra) {
        std::vector<std::string> args = {"--profile", "clients",    "run",   "--rm", "-T",
                                         "boto3",     "s3-control", "--url", control};
        args.insert(args.end(), extra);
        auto r = os::real_exec(compose_cmd(args));
        return r.code == 0 ? last_json(r.out) : std::nullopt;
    };
    const auto number = [](const boost::json::object& o, const char* key) -> std::int64_t {
        const auto* v = o.if_contains(key);
        return v != nullptr && v->is_int64()    ? v->as_int64()
               : v != nullptr && v->is_uint64() ? static_cast<std::int64_t>(v->as_uint64())
                                                : -1;
    };

    // The mock first, then every node recreated to tier sealed segments
    // five seconds after their last record (compose.yml reads these).
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "s3", "up", "-d", "s3mock"}));
    BOOST_REQUIRE_MESSAGE(eventually([&] { return s3({}).has_value(); }, 60s),
                          "the S3 mock never answered on " << control);
    ::setenv("KINESIS_SCENARIO_TIER_AFTER_MS", "5000", 1);
    ::setenv("KINESIS_SCENARIO_TIER_BUCKET", "kinesis-tier", 1);
    ::setenv("KINESIS_SCENARIO_TIER_ENDPOINT", "http://s3mock:9000", 1);
    os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "--force-recreate", "--no-deps",
                                                 "kin-1", "kin-2", "kin-3"}));
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 180s),
            service(n) << " never answered ListStreams with tiering on");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "tier", "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
    }

    // Slow uploads, so a kill lands while one is in flight, and the next
    // six uploads fail outright: the pass must retry them, and a successor
    // leader must finish what a killed one started.
    BOOST_REQUIRE(s3({"--put-delay", "400", "--fail-puts", "6"}).has_value());

    const std::string all = endpoint(1) + "," + endpoint(2) + "," + endpoint(3);
    constexpr int k_records = 3000;
    const auto count = std::to_string(k_records);
    os::CmdResult produced;
    std::thread producer([&] {
        produced = boto3({"batch-produce", "--endpoints", all, "--stream", "tier", "--count", count,
                          "--keys", "8", "--tag", "t", "--timeout", "600"});
    });
    for (int n : {1, 2, 3}) {
        // Long enough for a segment to seal and its upload to start.
        std::this_thread::sleep_for(8s);
        os::checked_exec(os::real_exec, compose_cmd({"kill", service(n)}));
        std::this_thread::sleep_for(std::chrono::milliseconds(k_failover_ms));
        os::checked_exec(os::real_exec, compose_cmd({"start", service(n)}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered after restarting");
    }
    producer.join();
    BOOST_REQUIRE_MESSAGE(produced.code == 0, "batch-produce failed:\n" << produced.out);

    // Every injected failure fired and the uploads went through anyway:
    // both shards have tiered segments once writes stop and the last ones
    // age past the threshold.
    BOOST_REQUIRE(s3({"--put-delay", "0"}).has_value());
    std::int64_t puts = -1;
    BOOST_TEST(eventually(
                   [&] {
                       auto j = s3({});
                       if (!j) {
                           return false;
                       }
                       puts = number(*j, "puts");
                       return number(*j, "fail_prefix_pending") == 0 && puts >= 2;
                   },
                   120s),
               "segments never tiered: " << puts << " successful PUTs");
    // Let the last segments age out and tier, so the read below goes to S3
    // for most of the stream.
    std::this_thread::sleep_for(15s);

    // Read back through every node, from the trim horizon: tiered segments
    // come back from the store (replicas dropped their copies), and every
    // record is there in order under each key.
    auto c = boto3({"lineage-consume", "--endpoints", all, "--stream", "tier", "--count", count,
                    "--keys", "8", "--tag", "t", "--timeout", "240"});
    BOOST_TEST(c.code == 0, "lineage-consume failed:\n" << c.out);
    BOOST_TEST(c.out.find("\"consumed\": " + count) != std::string::npos, c.out);
    BOOST_TEST_MESSAGE("tiering case: " << puts << " segment uploads");
}

// Task 19: channel delivery through node kills. Runs after the tiering
// case, whose S3 mock it reuses, and recreates the nodes again to deliver
// channels there. A second channel on the same stream is encrypted
// (Requirement 18.4): the nodes seal its objects under data keys from the
// local key provider, and the check opens every one with the passphrase.
BOOST_AUTO_TEST_CASE(channel_delivers_every_record_through_node_kills) {
    const logs_on_failure logs;
    static constexpr const char* k_kms_passphrase = "kinesis-scenario-kms-passphrase";
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "s3", "up", "-d", "s3mock"}));
    ::setenv("KINESIS_SCENARIO_CHANNEL_ENDPOINT", "http://s3mock:9000", 1);
    ::setenv("KINESIS_SCENARIO_CHANNEL_MAX_DELAY_MS", "5000", 1);
    ::setenv("KINESIS_SCENARIO_KMS", "local", 1);
    ::setenv("KINESIS_SCENARIO_KMS_PASSPHRASE", k_kms_passphrase, 1);
    os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "--force-recreate", "--no-deps",
                                                 "kin-1", "kin-2", "kin-3"}));
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 180s),
            service(n) << " never answered ListStreams with channel delivery on");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "chan", "--on-demand"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
        r = boto3({"channel-create", "--endpoint", endpoint(1), "--stream", "chan", "--channel",
                   "to-s3", "--bucket", "channel-out"},
                  k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 channel-create failed:\n" << r.out);
        r = boto3({"channel-create", "--endpoint", endpoint(1), "--stream", "chan", "--channel",
                   "to-s3-kms", "--bucket", "channel-kms", "--kms-key", "alias/channel-key"},
                  k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 channel-create (encrypted) failed:\n" << r.out);
    }

    const std::string all = endpoint(1) + "," + endpoint(2) + "," + endpoint(3);
    constexpr int k_records = 2000;
    const auto count = std::to_string(k_records);
    os::CmdResult produced;
    std::thread producer([&] {
        produced = boto3({"batch-produce", "--endpoints", all, "--stream", "chan", "--count", count,
                          "--keys", "8", "--tag", "ch", "--timeout", "600"});
    });
    for (int n : {1, 2, 3}) {
        // Long enough for a batch to come due and its object to be written.
        std::this_thread::sleep_for(8s);
        os::checked_exec(os::real_exec, compose_cmd({"kill", service(n)}));
        std::this_thread::sleep_for(std::chrono::milliseconds(k_failover_ms));
        os::checked_exec(os::real_exec, compose_cmd({"start", service(n)}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered after restarting");
    }
    producer.join();
    BOOST_REQUIRE_MESSAGE(produced.code == 0, "batch-produce failed:\n" << produced.out);

    auto c = boto3({"channel-check", "--s3", "http://s3mock:9000", "--bucket", "channel-out",
                    "--channel", "to-s3", "--count", count, "--keys", "8", "--tag", "ch",
                    "--timeout", "240"});
    BOOST_TEST(c.code == 0, "channel-check failed:\n" << c.out);
    BOOST_TEST(c.out.find("\"delivered\": " + count) != std::string::npos, c.out);

    // Every object of the encrypted channel is sealed and opens, and it too
    // holds every record in order.
    auto k = boto3({"channel-check", "--s3", "http://s3mock:9000", "--bucket", "channel-kms",
                    "--channel", "to-s3-kms", "--count", count, "--keys", "8", "--tag", "ch",
                    "--timeout", "240", "--kms-passphrase", k_kms_passphrase});
    BOOST_TEST(k.code == 0, "channel-check (encrypted) failed:\n" << k.out);
    BOOST_TEST(k.out.find("\"delivered\": " + count) != std::string::npos, k.out);
}

// Task 19: S3 Tables delivery through node kills, into a real Iceberg REST
// catalog. Runs after the channel case and reuses its S3 mock, which also
// holds the table's metadata, data files and dead letters.
BOOST_AUTO_TEST_CASE(tables_channel_commits_every_record_once_through_node_kills) {
    const logs_on_failure logs;
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "s3", "--profile", "tables", "up",
                                                 "-d", "s3mock", "iceberg-rest"}));
    const std::string catalog = "http://iceberg-rest:8181";
    const std::string s3 = "http://s3mock:9000";
    {
        // The table exists before the channel, as S3 Tables requires.
        auto r = boto3({"tables-create", "--catalog", catalog, "--s3", s3, "--namespace", "chan",
                        "--table", "events", "--timeout", "180"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 tables-create failed:\n" << r.out);
    }
    ::setenv("KINESIS_SCENARIO_CHANNEL_ENDPOINT", s3.c_str(), 1);
    ::setenv("KINESIS_SCENARIO_CHANNEL_MAX_DELAY_MS", "5000", 1);
    ::setenv("KINESIS_SCENARIO_ICEBERG_URI", catalog.c_str(), 1);
    ::setenv("KINESIS_SCENARIO_ICEBERG_SIGV4", "false", 1);
    os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "--force-recreate", "--no-deps",
                                                 "kin-1", "kin-2", "kin-3"}));
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 180s),
            service(n) << " never answered ListStreams with the Iceberg catalog set");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", "tbl", "--on-demand"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
        r = boto3({"channel-create", "--endpoint", endpoint(1), "--stream", "tbl", "--channel",
                   "to-tables", "--table-bucket",
                   "arn:aws:s3tables:us-east-1:111122223333:bucket/warehouse", "--namespace",
                   "chan", "--table", "events", "--bucket", "tables-dead"},
                  k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 channel-create (tables) failed:\n" << r.out);
    }

    const std::string all = endpoint(1) + "," + endpoint(2) + "," + endpoint(3);
    constexpr int k_records = 2000;
    const auto count = std::to_string(k_records);
    os::CmdResult produced;
    std::thread producer([&] {
        produced = boto3({"batch-produce", "--endpoints", all, "--stream", "tbl", "--count", count,
                          "--keys", "8", "--tag", "tb", "--json", "--timeout", "600"});
    });
    for (int n : {1, 2, 3}) {
        // Long enough for a batch to come due and be committed.
        std::this_thread::sleep_for(8s);
        os::checked_exec(os::real_exec, compose_cmd({"kill", service(n)}));
        std::this_thread::sleep_for(std::chrono::milliseconds(k_failover_ms));
        os::checked_exec(os::real_exec, compose_cmd({"start", service(n)}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 120s),
            service(n) << " never answered after restarting");
    }
    producer.join();
    BOOST_REQUIRE_MESSAGE(produced.code == 0, "batch-produce failed:\n" << produced.out);

    auto c = boto3({"tables-check", "--catalog", catalog, "--s3", s3, "--namespace", "chan",
                    "--table", "events", "--count", count, "--tag", "tb", "--timeout", "240"});
    BOOST_TEST(c.code == 0, "tables-check failed:\n" << c.out);
    BOOST_TEST(c.out.find("\"delivered\": " + count) != std::string::npos, c.out);
    BOOST_TEST_MESSAGE("tables case: " << c.out);
}

// ---- migration (kinesis-independent-layers task 14) -------------------------

namespace {

/// One live-migration admin call through `node`'s own binary, with its
/// environment (`kinesis_gateway_node --admin`): the answer's body, or
/// nullopt on a non-2xx answer or none.
std::optional<boost::json::object> admin(const std::string& node, const std::string& method,
                                         const std::string& op, const std::string& body = {}) {
    std::vector<std::string> args = {"exec",    "-T",   node, "/usr/local/bin/kinesis_gateway_node",
                                     "--admin", method, op};
    if (!body.empty()) {
        args.push_back(body);
    }
    auto r = os::real_exec(compose_cmd(args));
    if (r.code != 0) {
        BOOST_TEST_MESSAGE(node << " --admin " << method << " " << op << ": " << r.out);
        return std::nullopt;
    }
    return last_json(r.out);
}

/// KPL, aggregating, writes `count` records tagged `tag` to `stream`
/// through `target` (host:port), run again whole if any record fails: a
/// retry can write a record twice, never lose one. Runs on a producer
/// thread too, so it reports on stderr rather than through Boost.Test.
bool kpl_produce(const std::string& target, const std::string& stream, const std::string& tag,
                 int count) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        auto r = os::real_exec(compose_cmd({"--profile", "clients", "run", "--rm", "-T", "kpl",
                                            target, stream, std::to_string(count), tag}));
        if (r.code == 0) {
            return true;
        }
        std::cerr << "KPL " << tag << " through " << target << " failed (attempt " << attempt + 1
                  << "):\n"
                  << r.out << "\n";
        std::this_thread::sleep_for(5s);
    }
    return false;
}

/// What every endpoint answers when a KPL run gave up: one PutRecord
/// through each front door and the data nodes still up, and the
/// evacuation's view, so a failure says where writes stop.
void diagnose_writes(const std::string& stream) {
    for (const auto* url : {"http://kin-gw:4567", "http://kin-fe:4567", "http://kin-1:4567",
                            "http://kin-2:4567", "http://kin-3:4567"}) {
        auto r = aws_cli_at(
            url, {"put-record", "--stream-name", stream, "--partition-key", "pk-diagnose", "--data",
                  "ZGlhZ25vc2U=", "--cli-binary-format", "base64"});
        std::cerr << "diagnose: put-record through " << url << " exit " << r.code << ":\n"
                  << r.out << "\n";
    }
    for (const auto* node : {"kin-2", "kin-3", "kin-4"}) {
        auto r =
            os::real_exec(compose_cmd({"exec", "-T", node, "/usr/local/bin/kinesis_gateway_node",
                                       "--admin", "GET", "evacuate"}));
        std::cerr << "diagnose: " << node << " GET evacuate exit " << r.code << ":\n"
                  << r.out << "\n";
    }
}

/// Each data node's view of the evacuation (`GET evacuate`), for a
/// failure message: which groups each still has in flight and where.
std::string evacuation_views() {
    std::string out;
    for (const auto* node : {"kin-1", "kin-2", "kin-3", "kin-4"}) {
        auto r =
            os::real_exec(compose_cmd({"exec", "-T", node, "/usr/local/bin/kinesis_gateway_node",
                                       "--admin", "GET", "evacuate"}));
        out += std::string("\n  ") + node + ": " + r.out;
    }
    return out;
}

std::string segment_node_service(const std::string& id) {
    // 21..24 are kin-seg-1..kin-seg-4 (compose.yml).
    return "kin-seg-" + std::to_string(std::stoi(id) - 20);
}

/// A data node's `GET volume`: the volume it opened, whether it answers,
/// whether the catalog moved it, and the catalog's records (task 10).
std::optional<boost::json::object> volume_view(int n) {
    return admin(service(n), "GET", "volume");
}

/// The catalog record for `replica` in a `GET volume` answer.
std::optional<boost::json::object> catalog_record(const boost::json::object& view,
                                                  const std::string& replica) {
    const auto* c = view.if_contains("catalog");
    if (c == nullptr || !c->is_array()) {
        return std::nullopt;
    }
    for (const auto& r : c->as_array()) {
        if (r.is_object() && text_at(r.as_object(), {"replica"}) == replica) {
            return r.as_object();
        }
    }
    return std::nullopt;
}

std::int64_t number_at(const boost::json::object& o, const char* key) {
    const auto* v = o.if_contains(key);
    if (v == nullptr) {
        return -1;
    }
    boost::system::error_code ec;
    const auto n = v->to_number<std::int64_t>(ec);
    return ec ? -1 : n;
}

}  // namespace

// Task 14: the whole migration path both ways in containers, under a KPL
// producer and two KCL 2.x workers, killing one node of each layer along the
// way. From every role on kin-1..kin-3:
//
//   1. gateway apart: KPL writes through kin-gw; kin-gw is killed and KPL
//      writes through kin-fe until it is back;
//   2. front end apart: kin-fe is killed while KPL writes through kin-gw,
//      which hands its calls to kin-1 meanwhile;
//   3. data apart: kin-1's replicas are evacuated to kin-4, a data-only node
//      that joins, while KPL writes; kin-1 is released and restarts as a
//      front end without data; kin-2 is killed while KPL writes;
//   4. segments apart: kin-3's segments move in place to its volume on a
//      segment node while KPL writes, and that segment node is killed while
//      KPL writes;
//
// then back: kin-3's segments move home, kin-1 restarts as a data node and
// kin-4's replicas are evacuated to it, kin-4 is released and stopped, and
// KPL writes through kin-1 again. One KCL worker reads through kin-2 and one
// through kin-gw: every KPL record is processed, and no shard is processed
// by two workers at once for longer than the failover time.
BOOST_AUTO_TEST_CASE(kpl_and_kcl_run_through_the_migration_path_both_ways) {
    const logs_on_failure logs;
    const std::string stream = "mig";
    const std::string gateway = "kin-gw:4567";
    const std::string front_end = "kin-fe:4567";

    // The segment nodes first, then the founding nodes recreated with the
    // segment layer set (their segments stay on their own disks until a
    // store move: they keep the segments role).
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "migration", "up", "-d", "kin-seg-1",
                                                 "kin-seg-2", "kin-seg-3"}));
    ::setenv("KINESIS_SCENARIO_SEGMENT_NODES",
             "21=kin-seg-1:4567,22=kin-seg-2:4567,23=kin-seg-3:4567", 1);
    os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "--force-recreate", "--no-deps",
                                                 "kin-1", "kin-2", "kin-3"}));
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 180s),
            service(n) << " never answered ListStreams with the segment layer set");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(2), "--stream", stream, "--shards", "4"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
    }

    std::set<std::string> expected;
    const auto produce = [&](const std::string& target, const std::string& tag, int count) {
        const bool ok = kpl_produce(target, stream, tag, count);
        if (!ok) {
            diagnose_writes(stream);
        }
        BOOST_REQUIRE_MESSAGE(ok, "KPL never wrote " << tag << " through " << target);
        for (int i = 0; i < count; ++i) {
            expected.insert(tag + "-" + std::to_string(i));
        }
    };
    // KPL in the background while a migration step runs.
    const auto produce_during = [&](const std::string& target, const std::string& tag, int count,
                                    const std::function<void()>& step) {
        bool ok = false;
        std::thread producer([&] { ok = kpl_produce(target, stream, tag, count); });
        // A failed requirement in the step throws: join on the way out.
        struct joiner {
            std::thread& _t;
            ~joiner() {
                if (_t.joinable()) {
                    _t.join();
                }
            }
        } join_on_exit{producer};
        step();
        producer.join();
        if (!ok) {
            diagnose_writes(stream);
        }
        BOOST_REQUIRE_MESSAGE(ok, "KPL never wrote " << tag << " through " << target);
        for (int i = 0; i < count; ++i) {
            expected.insert(tag + "-" + std::to_string(i));
        }
    };
    const auto events = [] {
        return kcl_events(
            {"--profile", "migration", "logs", "--no-color", "kcl-mig-1", "kcl-mig-2"});
    };
    const auto all_seen = [&] {
        const auto seen = kcl_records(events());
        return std::includes(seen.begin(), seen.end(), expected.begin(), expected.end());
    };
    const auto answers = [](const std::string& url, const std::string& what) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli_at(url, {"list-streams"}).code == 0; }, 180s),
            what << " never answered ListStreams");
    };
    // Kills `svc` and starts it again after `down` whatever `meanwhile` is
    // doing: a node that stays down until KPL has used up its retries
    // tests a longer outage than the step means to (and a data node whose
    // segment node is down stops applying until it is back).
    const auto kill_and_start = [](const std::string& svc, std::chrono::seconds down,
                                   const std::function<void()>& meanwhile) {
        os::checked_exec(os::real_exec, compose_cmd({"kill", svc}));
        int started = -1;
        std::thread restarter([&] {
            std::this_thread::sleep_for(down);
            started = os::real_exec(compose_cmd({"start", svc})).code;
        });
        struct joiner {
            std::thread& _t;
            ~joiner() {
                if (_t.joinable()) {
                    _t.join();
                }
            }
        } join_on_exit{restarter};
        meanwhile();
        restarter.join();
        BOOST_REQUIRE_MESSAGE(started == 0, svc << " did not start again");
    };
    const auto evacuate = [&](const std::string& body) {
        BOOST_REQUIRE_MESSAGE(admin("kin-2", "POST", "evacuate", body).has_value(),
                              "evacuate " << body << " was refused");
        BOOST_REQUIRE_MESSAGE(eventually(
                                  [&] {
                                      const auto st = admin("kin-2", "GET", "evacuate");
                                      const auto* done = st ? st->if_contains("done") : nullptr;
                                      return done != nullptr && done->is_bool() && done->as_bool();
                                  },
                                  300s),
                              "evacuate " << body << " never finished: " << evacuation_views());
    };
    // Releases an evacuee, asking again while it refuses: the evacuee
    // checks the evacuation is done in every data node's view, and its own
    // first call to a peer that was just recreated can fail (under rootless
    // Podman the peer is on a new address that the evacuee's resolver has
    // not looked up yet), which the test's done, read through kin-2, does
    // not show. An operator would ask again the same way.
    const auto release = [&](const std::string& evacuee) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return admin(evacuee, "POST", "release").has_value(); }, 60s),
            evacuee << " was not released");
    };
    // Starts a store move on kin-3.
    const auto start_store_move = [&](const std::string& body) {
        BOOST_REQUIRE_MESSAGE(admin("kin-3", "POST", "store-move", body).has_value(),
                              "store-move " << body << " was refused");
    };
    // Waits for kin-3's store move to finish; its report, once done. The
    // move is started once, never again on a refusal: kin-3's first calls
    // to a segment node that was just restarted, or whose name it has not
    // looked up yet, can fail for some seconds (ten after kin-seg-3 was
    // ready, and 30 s or more while aardvark-dns stalls under rootless
    // Podman), and the move waits that out itself.
    const auto finish_store_move = [&](const std::string& body) {
        boost::json::object report;
        BOOST_REQUIRE_MESSAGE(eventually(
                                  [&] {
                                      const auto st = admin("kin-3", "GET", "store-move");
                                      if (!st || text_at(*st, {"state"}) == "running") {
                                          return false;
                                      }
                                      report = *st;
                                      return true;
                                  },
                                  300s),
                              "store-move " << body << " never finished");
        BOOST_REQUIRE_MESSAGE(text_at(report, {"state"}) == "done",
                              "store-move " << body << ": " << boost::json::serialize(report));
        BOOST_TEST_MESSAGE("store-move " << body << ": " << boost::json::serialize(report));
        return report;
    };
    const auto store_move = [&](const std::string& body) {
        start_store_move(body);
        return finish_store_move(body);
    };

    // Co-located: the workers start, KPL writes through a co-located node.
    os::checked_exec(os::real_exec,
                     compose_cmd({"--profile", "migration", "up", "-d", "kcl-mig-1", "kcl-mig-2"}));
    produce(service(2) + ":4567", "m0", 200);
    BOOST_REQUIRE_MESSAGE(eventually(all_seen, 240s),
                          "the KCL workers never processed the first KPL records");

    // 1. The gateway layer: KPL through kin-gw, then kin-gw killed while KPL
    //    writes through the front end behind it.
    BOOST_TEST_CONTEXT("gateway apart") {
        produce(gateway, "m1", 200);
        kill_and_start("kin-gw", 20s, [&] { produce(front_end, "m2", 200); });
        answers("http://" + gateway, "kin-gw after its restart");
    }

    // 2. The front-end layer: kin-fe killed while KPL writes through kin-gw,
    //    which hands its calls to kin-1 meanwhile.
    BOOST_TEST_CONTEXT("front end apart") {
        kill_and_start("kin-fe", 20s, [&] { produce(gateway, "m3", 200); });
        answers("http://" + front_end, "kin-fe after its restart");
    }

    // 3. The data layer: kin-1's replicas to kin-4 while KPL writes, kin-1
    //    released and restarted without data, then kin-2 killed while KPL
    //    writes (the replicas left are on kin-2, kin-3 and kin-4).
    BOOST_TEST_CONTEXT("data apart") {
        os::checked_exec(os::real_exec,
                         compose_cmd({"--profile", "migration", "up", "-d", "--no-deps", "kin-4"}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return admin("kin-4", "GET", "evacuate").has_value(); }, 120s),
            "kin-4 never answered an admin call");
        produce_during(gateway, "m4", 400, [&] {
            evacuate(R"({"node":"1","targets":[{"id":"4","raft":"http://kin-4:7100",)"
                     R"("gateway":"kin-4:4567"}]})");
        });
        release("kin-1");
        ::setenv("KINESIS_SCENARIO_KIN1_ROLES", "gateway,front_end", 1);
        ::setenv("KINESIS_SCENARIO_KIN1_DATA_NODES", "kin-2:4567,kin-3:4567,kin-4:4567", 1);
        os::checked_exec(os::real_exec,
                         compose_cmd({"up", "-d", "--force-recreate", "--no-deps", "kin-1"}));
        answers(endpoint(1), "kin-1 as a front end without data");
        kill_and_start(service(2), std::chrono::seconds(k_failover_ms / 1000 + 5),
                       [&] { produce(gateway, "m5", 200); });
        answers(endpoint(2), "kin-2 after its restart");
    }

    // 4. The segment layer: kin-3's segments to its volume while KPL
    //    writes, then the segment node holding it killed while KPL writes.
    BOOST_TEST_CONTEXT("segments apart") {
        boost::json::object moved;
        produce_during(gateway, "m6", 400, [&] { moved = store_move(R"({"to":"volume"})"); });
        const auto holder = text_at(moved, {"to"});
        BOOST_REQUIRE_MESSAGE(
            !holder.empty(), "store-move named no segment node: " << boost::json::serialize(moved));
        // Back well inside the minute after which the catalog would move the
        // volume elsewhere.
        kill_and_start(segment_node_service(holder), 25s, [&] { produce(gateway, "m7", 200); });
        answers(endpoint(3), "kin-3 after its segment node restarted");
    }

    // 5. A store move to a volume on another segment node, one that does
    //    not answer for longer than the ten seconds a move once waited for
    //    its target (as a cold name under an aardvark-dns stall does not:
    //    DynamoDB's move failed that way on main, run 48431705151). The
    //    move waits it out instead of refusing, and the target's silences
    //    before the switch do not mark kin-3's volume, still the old one,
    //    unreachable.
    BOOST_TEST_CONTEXT("segments to another volume") {
        const auto before = volume_view(3);
        BOOST_REQUIRE_MESSAGE(before.has_value(), "kin-3 never answered GET volume");
        const auto from = text_at(*before, {"opened", "segment_node"});
        BOOST_REQUIRE_MESSAGE(!from.empty(),
                              "kin-3 is on no volume: " << boost::json::serialize(*before));
        std::string other;
        for (const std::string id : {"21", "22", "23"}) {
            if (other.empty() && id != from) {
                other = id;
            }
        }
        const auto body = R"({"to":"volume","segment_node":")" + other + R"("})";
        produce_during(gateway, "m7b", 400, [&] {
            os::checked_exec(os::real_exec, compose_cmd({"kill", segment_node_service(other)}));
            start_store_move(body);
            std::this_thread::sleep_for(12s);
            const auto st = admin("kin-3", "GET", "store-move");
            BOOST_TEST((st && text_at(*st, {"state"}) == "running"),
                       "store-move " << body << " with its target down for 12 s: "
                                     << (st ? boost::json::serialize(*st) : "no answer"));
            const auto v = volume_view(3);
            BOOST_TEST((v && v->at("reachable").as_bool()),
                       "kin-3's volume on " << from << " marked unreachable by the move's target: "
                                            << (v ? boost::json::serialize(*v) : "no answer"));
            os::checked_exec(os::real_exec, compose_cmd({"start", segment_node_service(other)}));
            const auto moved = finish_store_move(body);
            BOOST_TEST(text_at(moved, {"to"}) == other);
        });
        answers(endpoint(3), "kin-3 on its new volume");
    }

    // And back, the same way in reverse.
    BOOST_TEST_CONTEXT("segments home") {
        produce_during(gateway, "m8", 400, [&] { (void)store_move(R"({"to":"local"})"); });
    }
    BOOST_TEST_CONTEXT("data home") {
        ::setenv("KINESIS_SCENARIO_KIN1_ROLES", "gateway,front_end,data,segments", 1);
        ::setenv("KINESIS_SCENARIO_KIN1_DATA_NODES", "", 1);
        os::checked_exec(os::real_exec,
                         compose_cmd({"up", "-d", "--force-recreate", "--no-deps", "kin-1"}));
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return admin("kin-1", "GET", "evacuate").has_value(); }, 120s),
            "kin-1 never answered an admin call as a data node");
        produce_during(gateway, "m9", 400,
                       [&] { evacuate(R"({"node":"4","targets":[{"id":"1"}]})"); });
        release("kin-4");
        os::checked_exec(os::real_exec, compose_cmd({"--profile", "migration", "stop", "kin-4"}));
        answers(endpoint(1), "kin-1 back as a data node");
    }
    BOOST_TEST_CONTEXT("co-located again") {
        produce(service(1) + ":4567", "m10", 200);
    }

    BOOST_TEST(eventually(all_seen, 300s), "the KCL workers never processed every KPL record");
    const auto evs = events();
    const auto seen = kcl_records(evs);
    std::vector<std::string> missing;
    std::set_difference(expected.begin(), expected.end(), seen.begin(), seen.end(),
                        std::back_inserter(missing));
    BOOST_TEST(missing.empty(), missing.size() << " of " << expected.size()
                                               << " KPL records never processed, first "
                                               << (missing.empty() ? "" : missing.front()));
    for (const auto& b : double_ownership(evs)) {
        BOOST_ERROR("shard processed by two workers past the failover time: " << b);
    }
    BOOST_TEST_MESSAGE("migration case: " << expected.size() << " KPL records, " << seen.size()
                                          << " distinct records processed");
    os::real_exec(compose_cmd({"--profile", "migration", "stop", "kcl-mig-1", "kcl-mig-2"}));
}

// Task 10: a lost segment node's volume moves to another segment node and
// its data node restores into it, with no acknowledged write lost.
BOOST_AUTO_TEST_CASE(a_lost_segment_node_s_volume_moves_and_no_acknowledged_write_is_lost) {
    const logs_on_failure logs;
    const std::string stream = "vol";

    // A clean slate: the earlier cases leave nodes recreated with their
    // own settings (and the migration case leaves kin-1 a front end).
    os::try_exec(os::real_exec,
                 compose_cmd({"--profile", "clients", "--profile", "kcl", "--profile", "kcl-efo",
                              "--profile", "s3", "--profile", "tables", "--profile", "leases",
                              "--profile", "migration", "down", "-v", "--remove-orphans"}));
    ::setenv("KINESIS_SCENARIO_SEGMENT_NODES",
             "21=kin-seg-1:4567,22=kin-seg-2:4567,23=kin-seg-3:4567,24=kin-seg-4:4567", 1);
    ::setenv("KINESIS_SCENARIO_KIN1_ROLES", "gateway,front_end,data", 1);
    ::setenv("KINESIS_SCENARIO_KIN1_DATA_NODES", "", 1);
    ::setenv("KINESIS_SCENARIO_DATA_ROLES", "gateway,front_end,data", 1);
    ::setenv("KINESIS_SCENARIO_VOLUME_REPLACE_AFTER_MS", "15000", 1);
    // Put back for whatever runs after this case, whichever way it ends.
    struct restore_env {
        ~restore_env() {
            for (const auto* v : {"KINESIS_SCENARIO_SEGMENT_NODES", "KINESIS_SCENARIO_KIN1_ROLES",
                                  "KINESIS_SCENARIO_KIN1_DATA_NODES", "KINESIS_SCENARIO_DATA_ROLES",
                                  "KINESIS_SCENARIO_VOLUME_REPLACE_AFTER_MS"}) {
                ::unsetenv(v);
            }
        }
    } restore;
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "migration", "up", "-d", "kin-seg-1",
                                                 "kin-seg-2", "kin-seg-3", "kin-seg-4"}));
    os::checked_exec(os::real_exec,
                     compose_cmd({"up", "-d", "--no-deps", "kin-1", "kin-2", "kin-3"}));
    for (int n : {1, 2, 3}) {
        BOOST_REQUIRE_MESSAGE(
            eventually([&] { return aws_cli(n, {"list-streams"}).code == 0; }, 180s),
            service(n) << " never answered ListStreams on its volume");
    }
    {
        auto r = boto3({"create", "--endpoint", endpoint(1), "--stream", stream, "--shards", "4"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create failed:\n" << r.out);
    }
    const auto all = endpoint(1) + "," + endpoint(2) + "," + endpoint(3);
    const auto produce = [&](const std::string& endpoints, const std::string& tag, int count,
                             int timeout_s) {
        auto r = boto3({"ordered-produce", "--endpoints", endpoints, "--stream", stream, "--count",
                        std::to_string(count), "--keys", "8", "--tag", tag, "--timeout",
                        std::to_string(timeout_s)});
        BOOST_TEST_MESSAGE("ordered-produce " << tag << ": " << r.out);
        return r;
    };
    const auto consume = [&](const std::string& endpoints, const std::string& tag, int count) {
        auto r = boto3({"lineage-consume", "--endpoints", endpoints, "--stream", stream, "--count",
                        std::to_string(count), "--keys", "8", "--tag", tag, "--timeout", "180"});
        BOOST_TEST(r.code == 0, "lineage-consume " << tag << " failed:\n" << r.out);
    };
    const auto views = [] {
        std::string out;
        for (int n : {1, 2, 3}) {
            const auto v = volume_view(n);
            out += "\n  " + service(n) + ": " + (v ? boost::json::serialize(*v) : "no answer");
        }
        return out;
    };

    // Every replica's volume is in the catalog, on kin-seg-1..kin-seg-3.
    BOOST_REQUIRE_MESSAGE(eventually(
                              [&] {
                                  const auto v = volume_view(1);
                                  return v && catalog_record(*v, "1") && catalog_record(*v, "2") &&
                                         catalog_record(*v, "3");
                              },
                              120s),
                          "the catalog never held every replica's volume:" << views());
    {
        auto r = produce(all, "before", 300, 300);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "ordered-produce before failed:\n" << r.out);
    }

    // The victim: the data node leading the most groups, so the case also
    // shows a leader on a lost volume handing its groups over.
    int victim = 1;
    std::int64_t most = -1;
    for (int n : {1, 2, 3}) {
        if (const auto v = volume_view(n); v && number_at(*v, "groups_led") > most) {
            most = number_at(*v, "groups_led");
            victim = n;
        }
    }
    const auto before = volume_view(victim);
    BOOST_REQUIRE(before.has_value());
    const auto* opened = before->if_contains("opened");
    BOOST_REQUIRE_MESSAGE(opened != nullptr && opened->is_object(),
                          service(victim)
                              << " opened no volume: " << boost::json::serialize(*before));
    const auto lost = text_at(opened->as_object(), {"segment_node"});
    const auto lost_epoch = number_at(opened->as_object(), "epoch");
    BOOST_TEST_MESSAGE(service(victim) << " leads " << most << " groups on segment node " << lost
                                       << "; killing " << segment_node_service(lost));
    os::checked_exec(os::real_exec,
                     compose_cmd({"--profile", "migration", "kill", segment_node_service(lost)}));

    // The two other data nodes keep taking writes: a leader on the lost
    // volume would fail every write until restarted, so a minute is plenty.
    std::string others;
    int survivor = 0;
    for (int n : {1, 2, 3}) {
        if (n != victim) {
            others += (others.empty() ? "" : ",") + endpoint(n);
            survivor = n;
        }
    }
    {
        auto r = produce(others, "during", 300, 60);
        if (r.code != 0) {
            BOOST_FAIL("writes stopped with segment node " << lost << " gone:\n"
                                                           << r.out << views());
        }
    }

    // The catalog moves the volume to a segment node that answers, at the
    // next epoch, and the victim reports the move.
    std::string moved_to;
    BOOST_REQUIRE_MESSAGE(eventually(
                              [&] {
                                  const auto v = volume_view(victim);
                                  if (!v || text_at(*v, {"moved"}).empty()) {
                                      return false;
                                  }
                                  const auto rec = catalog_record(*v, std::to_string(victim));
                                  if (!rec || number_at(*rec, "epoch") <= lost_epoch) {
                                      return false;
                                  }
                                  moved_to = text_at(*rec, {"segment_node"});
                                  return true;
                              },
                              120s),
                          "the volume never moved off segment node " << lost << ":" << views());
    BOOST_TEST(moved_to != lost);
    {
        const auto v = volume_view(survivor);
        BOOST_REQUIRE(v.has_value());
        const auto rec = catalog_record(*v, std::to_string(victim));
        BOOST_TEST((rec && text_at(*rec, {"segment_node"}) == moved_to),
                   service(survivor) << "'s catalog disagrees: " << boost::json::serialize(*v));
    }

    // The operator's restart: the victim opens the new volume and
    // restores into it from a snapshot and its peers.
    os::checked_exec(os::real_exec, compose_cmd({"restart", service(victim)}));
    BOOST_REQUIRE_MESSAGE(eventually(
                              [&] {
                                  const auto v = volume_view(victim);
                                  const auto* o = v ? v->if_contains("opened") : nullptr;
                                  return o != nullptr && o->is_object() &&
                                         text_at(o->as_object(), {"segment_node"}) == moved_to &&
                                         number_at(o->as_object(), "epoch") > lost_epoch &&
                                         text_at(*v, {"moved"}).empty() &&
                                         v->at("reachable").as_bool();
                              },
                              180s),
                          service(victim) << " never opened its new volume on segment node "
                                          << moved_to << ":" << views());
    BOOST_REQUIRE_MESSAGE(
        eventually([&] { return aws_cli(victim, {"list-streams"}).code == 0; }, 180s),
        service(victim) << " never answered ListStreams on its new volume");

    // Another data node stops: the restored replica is now half the
    // quorum, so nothing commits unless it appends, and every record read
    // comes from the two replicas left.
    int stopped = 0;
    for (int n : {1, 2, 3}) {
        if (n != victim && n != survivor) {
            stopped = n;
        }
    }
    os::checked_exec(os::real_exec, compose_cmd({"stop", service(stopped)}));
    const auto pair = endpoint(victim) + "," + endpoint(survivor);
    {
        auto r = produce(pair, "after", 200, 300);
        if (r.code != 0) {
            BOOST_FAIL("ordered-produce after failed with " << service(stopped) << " stopped:\n"
                                                            << r.out << views());
        }
    }
    consume(pair, "before", 300);
    consume(pair, "during", 300);
    consume(pair, "after", 200);

    os::checked_exec(os::real_exec, compose_cmd({"start", service(stopped)}));
}

// Task 15: the four-way split as a layout of its own, every client through
// the gateway layer. Runs last: it recreates every node.
BOOST_AUTO_TEST_CASE(every_client_runs_against_the_four_way_split) {
    const logs_on_failure logs;
    os::try_exec(
        os::real_exec,
        compose_cmd({"--profile", "clients",   "--profile",       "kcl",    "--profile", "kcl-efo",
                     "--profile", "s3",        "--profile",       "tables", "--profile", "leases",
                     "--profile", "migration", "--profile",       "kpl",    "--profile", "split",
                     "down",      "-v",        "--remove-orphans"}));
    ::setenv("KINESIS_SCENARIO_SEGMENT_NODES",
             "21=kin-seg-1:4567,22=kin-seg-2:4567,23=kin-seg-3:4567", 1);
    ::setenv("KINESIS_SCENARIO_KIN1_ROLES", "data", 1);
    ::setenv("KINESIS_SCENARIO_KIN1_DATA_NODES", "", 1);
    ::setenv("KINESIS_SCENARIO_DATA_ROLES", "data", 1);
    ::setenv("KINESIS_SCENARIO_GW_FRONT_ENDS", "kin-fe:4567", 1);
    struct restore_env {
        ~restore_env() {
            for (const auto* v : {"KINESIS_SCENARIO_SEGMENT_NODES", "KINESIS_SCENARIO_KIN1_ROLES",
                                  "KINESIS_SCENARIO_KIN1_DATA_NODES", "KINESIS_SCENARIO_DATA_ROLES",
                                  "KINESIS_SCENARIO_GW_FRONT_ENDS"}) {
                ::unsetenv(v);
            }
        }
    } restore;
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "migration", "up", "-d", "kin-seg-1",
                                                 "kin-seg-2", "kin-seg-3"}));
    os::checked_exec(os::real_exec,
                     compose_cmd({"up", "-d", "--no-deps", "kin-1", "kin-2", "kin-3"}));
    os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "--no-deps", "kin-fe", "kin-gw"}));
    const auto& gw = k_gateway_endpoint;
    const auto& fe = k_front_end_endpoint;
    BOOST_REQUIRE_MESSAGE(
        eventually([&] { return aws_cli_at(gw, {"list-streams"}).code == 0; }, 240s),
        "kin-gw never answered ListStreams over the split layers");

    // 1. The AWS CLI: created through the gateway, ACTIVE through both
    //    layers, a write through the gateway read back with an iterator the
    //    front end issued.
    BOOST_REQUIRE_MESSAGE(
        eventually(
            [&] {
                auto r = aws_cli_at(
                    gw, {"create-stream", "--stream-name", "split-cli", "--shard-count", "2"},
                    k_admin_id, k_admin_secret);
                return r.code == 0 || r.out.find("ResourceInUseException") != std::string::npos;
            },
            120s),
        "CreateStream through kin-gw never succeeded");
    for (const auto& url : {gw, fe}) {
        BOOST_TEST(eventually(
                       [&] {
                           auto r = aws_cli_at(
                               url, {"describe-stream-summary", "--stream-name", "split-cli"});
                           return r.code == 0 && r.out.find("\"ACTIVE\"") != std::string::npos;
                       },
                       60s),
                   url << " never saw split-cli ACTIVE");
    }
    std::string shard;
    {
        auto r =
            aws_cli_at(gw, {"put-record", "--stream-name", "split-cli", "--partition-key", "pk",
                            "--data", "aGVsbG8gc3BsaXQ=", "--cli-binary-format", "base64"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "put-record through kin-gw failed:\n" << r.out);
        const auto j = last_json(r.out);
        BOOST_REQUIRE(j.has_value());
        shard = text_at(*j, {"ShardId"});
    }
    std::string iterator;
    {
        auto r = aws_cli_at(fe, {"get-shard-iterator", "--stream-name", "split-cli", "--shard-id",
                                 shard, "--shard-iterator-type", "TRIM_HORIZON"});
        BOOST_REQUIRE_MESSAGE(r.code == 0, "get-shard-iterator through kin-fe failed:\n" << r.out);
        const auto j = last_json(r.out);
        BOOST_REQUIRE(j.has_value());
        iterator = text_at(*j, {"ShardIterator"});
    }
    BOOST_TEST(eventually(
                   [&] {
                       auto r = aws_cli_at(gw, {"get-records", "--shard-iterator", iterator});
                       return r.code == 0 && r.out.find("aGVsbG8gc3BsaXQ=") != std::string::npos;
                   },
                   30s),
               "kin-gw never served the record through kin-fe's iterator");

    // 2. boto3: 500 records in through the gateway, all out across both
    //    layers, once each and in order per shard.
    {
        auto r = boto3({"create", "--endpoint", gw, "--stream", "split-py", "--shards", "3"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create through kin-gw failed:\n" << r.out);
        auto p = boto3(
            {"produce", "--endpoint", gw, "--stream", "split-py", "--count", "500", "--tag", "s"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "boto3 produce through kin-gw failed:\n" << p.out);
        auto c = boto3(
            {"consume", "--endpoints", gw + "," + fe, "--stream", "split-py", "--expect", "500"});
        BOOST_REQUIRE_MESSAGE(c.code == 0, "boto3 consume through the split failed:\n" << c.out);
        BOOST_TEST(c.out.find("\"consumed\": 500") != std::string::npos, c.out);
    }

    // 3. aws-sdk-cpp: written through the front end, read through the
    //    gateway, and boto3 reads the same records.
    {
        auto r = sdk_cpp({"create", "--endpoint", gw, "--stream", "split-cpp", "--shards", "2"},
                         k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "sdk-cpp create through kin-gw failed:\n" << r.out);
        auto p = sdk_cpp(
            {"produce", "--endpoint", fe, "--stream", "split-cpp", "--count", "300", "--tag", "c"});
        BOOST_REQUIRE_MESSAGE(p.code == 0, "sdk-cpp produce through kin-fe failed:\n" << p.out);
        auto c =
            sdk_cpp({"consume", "--endpoints", gw, "--stream", "split-cpp", "--expect", "300"});
        BOOST_REQUIRE_MESSAGE(c.code == 0, "sdk-cpp consume through kin-gw failed:\n" << c.out);
        auto b = boto3({"consume", "--endpoints", gw, "--stream", "split-cpp", "--expect", "300"});
        BOOST_REQUIRE_MESSAGE(b.code == 0, "boto3 could not read sdk-cpp's records:\n" << b.out);
    }

    // 4. KPL aggregates through the gateway; KCL 2.x and 3.x deaggregate
    //    every user record through it, one with its leases on the cluster
    //    and one in Kythira's DynamoDB.
    {
        auto r = boto3({"create", "--endpoint", gw, "--stream", "split-kpl", "--shards", "2"},
                       k_admin_id, k_admin_secret);
        BOOST_REQUIRE_MESSAGE(r.code == 0, "boto3 create split-kpl failed:\n" << r.out);
    }
    constexpr int k_count = 500;
    {
        auto r = os::real_exec(
            compose_cmd({"--profile", "clients", "run", "--rm", "-T", "kpl", "kin-gw:4567",
                         "split-kpl", std::to_string(k_count), "kpl"}));
        BOOST_REQUIRE_MESSAGE(r.code == 0, "KPL through kin-gw failed:\n" << r.out);
        const auto out = last_json(r.out);
        BOOST_REQUIRE_MESSAGE(out.has_value(), "no JSON from KPL:\n" << r.out);
        BOOST_TEST(out->at("produced").as_int64() == k_count, r.out);
        BOOST_TEST(out->at("kinesis_records").as_int64() < k_count / 2, "KPL did not aggregate:\n"
                                                                            << r.out);
    }
    std::set<std::string> expected;
    for (int i = 0; i < k_count; ++i) {
        expected.insert("kpl-" + std::to_string(i));
    }
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "leases", "--profile", "split", "up",
                                                 "-d", "ddb-leases", "kcl2-split", "kcl3-split"}));
    for (const auto* worker : {"kcl2-split", "kcl3-split"}) {
        const auto seen = [&] {
            return kcl_records(kcl_events(
                {"--profile", "leases", "--profile", "split", "logs", "--no-color", worker}));
        };
        // KCL 3.x waits for its lease table's index before taking a lease.
        BOOST_TEST(eventually(
                       [&] {
                           const auto s = seen();
                           return std::includes(s.begin(), s.end(), expected.begin(),
                                                expected.end());
                       },
                       360s),
                   worker << " never read every KPL user record through kin-gw");
        const auto s = seen();
        std::vector<std::string> missing;
        std::set_difference(expected.begin(), expected.end(), s.begin(), s.end(),
                            std::back_inserter(missing));
        BOOST_TEST(missing.empty(), worker << ": " << missing.size() << " records never read");
    }
    os::try_exec(os::real_exec, compose_cmd({"--profile", "leases", "--profile", "split", "stop",
                                             "kcl2-split", "kcl3-split", "ddb-leases"}));

    // 5. The differential suite against the split: the gateway and the
    //    front end answer a seeded operation mix alike, and the gateway
    //    answers the AWS recordings as AWS did.
    {
        auto self = differential(
            {"self-check", "--endpoints", gw + "," + fe, "--seed", "15", "--steps", "80"});
        BOOST_TEST(self.code == 0, "self-check across kin-gw and kin-fe failed:\n" << self.out);
        auto replay = differential({"compare", "--endpoint", gw, "--recording",
                                    "/usr/local/share/kinesis-diff/", "--allow",
                                    "/usr/local/share/kinesis-diff/allow.json"});
        BOOST_TEST(replay.code == 0, "replay through kin-gw failed:\n" << replay.out);
    }
}
