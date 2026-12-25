// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The migration path in containers (.kiro/specs/sns-compatible-notifications/
// task 10, Requirements 11.1-11.3). services/sns/tests/docker/compose.yml
// starts three co-located sns_node containers and a Kythira SQS node for
// the subscriber queues, addressed by service name only. Under whichever
// runtime the harness selects (Docker or rootless Podman), with standard
// and FIFO publishers and consumers running throughout (sns_path_load.py,
// an SQS subscription and an HTTP subscription on each topic), the case
// walks doc/configuration.md's whole path:
//
//   * co-located to split: three segment nodes, three data nodes keeping
//     their publish logs in volumes there, two front ends, two delivery
//     nodes and two gateways start; the co-located nodes' replicas are
//     evacuated to the data nodes, released, and the co-located nodes
//     stop, leaving clients on the gateways;
//   * split to co-located: three new co-located nodes join, the data
//     nodes' replicas are evacuated to them, and the split layers stop;
//
// killing one node of every layer on the way with SIGKILL: a data node
// between evacuations, a front end, a segment node and a delivery node
// while the load goes through them, a gateway once only gateways serve, and
// on the way back a new co-located node. Each comes back and the path
// carries on. At the end every acknowledged publish has reached each of its
// subscribers, each FIFO group in order, and few were delivered twice.

#define BOOST_TEST_MODULE sns_path_scenario_test
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <boost/json.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace os = docker_chaos::os;

namespace {

constexpr const char* k_load = "kythira-sns-scenario-load";
constexpr const char* k_tool = "/usr/local/bin/sns_path_load.py";

std::string compose_file() {
    const char* env = std::getenv("KYTHIRA_SNS_COMPOSE_FILE");
    if ((env != nullptr) && (*env != 0)) {
        return env;
    }
    return "services/sns/tests/docker/compose.yml";
}

std::vector<std::string> compose_cmd(std::initializer_list<std::string> args) {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file(), "--profile", "split", "--profile", "back",
                           "--profile", "clients"});
    cmd.insert(cmd.end(), args);
    return cmd;
}

std::string service(int n) {
    return "sns-" + std::to_string(n);
}

std::string url(const std::string& svc) {
    return "http://" + svc + ":9911";
}

std::string url(int n) {
    return url(service(n));
}

/// The wall clock, to line the steps up with the load's log.
std::string now() {
    const auto t = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&t, &tm);
    std::array<char, 16> buf{};
    static_cast<void>(std::strftime(buf.data(), buf.size(), "%H:%M:%S", &tm));
    return buf.data();
}

std::string run_checked(const std::vector<std::string>& cmd) {
    return os::checked_exec(os::real_exec, cmd);
}

/// A one-off command in the clients image.
os::CmdResult client(std::vector<std::string> args) {
    auto cmd = compose_cmd({"run", "--rm", "-T", "clients", k_tool});
    cmd.insert(cmd.end(), args.begin(), args.end());
    return os::real_exec(cmd);
}

void up(std::initializer_list<std::string> services) {
    BOOST_TEST_MESSAGE(now() << " starting " << *services.begin() << " ...");
    auto cmd = compose_cmd({"up", "-d", "--no-deps"});
    cmd.insert(cmd.end(), services);
    run_checked(cmd);
}

void stop(std::initializer_list<std::string> services) {
    BOOST_TEST_MESSAGE(now() << " stopping " << *services.begin() << " ...");
    auto cmd = compose_cmd({"stop", "-t", "40"});
    cmd.insert(cmd.end(), services);
    run_checked(cmd);
}

/// Waits until each of `urls` answers the API.
void wait_for(const std::vector<std::string>& urls) {
    std::vector<std::string> args{"wait"};
    args.insert(args.end(), urls.begin(), urls.end());
    const auto r = client(args);
    BOOST_TEST_REQUIRE(r.code == 0, "nodes not answering: " << r.out);
}

/// SIGKILL, a pause, and a start: the node comes back from its volume.
void kill_and_restart(const std::string& svc, std::chrono::seconds down = 5s) {
    BOOST_TEST_MESSAGE(now() << " killing " << svc);
    run_checked(compose_cmd({"kill", "-s", "SIGKILL", svc}));
    std::this_thread::sleep_for(down);
    run_checked(compose_cmd({"start", svc}));
}

/// Moves data node `from`'s seat to `to` through data node `via`, and
/// waits until one of `data` leads and says the move is done. A call that
/// ends without an answer (a node killed meanwhile) is tried again.
void evacuate(int via, int from, int to, const std::vector<int>& data) {
    std::vector<std::string> args{"move", url(via), std::to_string(from), std::to_string(to)};
    for (const int d : data) {
        args.push_back(url(d));
    }
    os::CmdResult r;
    for (int i = 0; i < 3; ++i) {
        r = client(args);
        if (r.code == 0) {
            BOOST_TEST_MESSAGE(now() << " evacuated " << from << " to " << to << ":\n" << r.out);
            return;
        }
        std::this_thread::sleep_for(5s);
    }
    BOOST_TEST_REQUIRE(r.code == 0, "evacuating " << from << " to " << to << ": " << r.out);
}

/// The evacuee's own release: its replica is discarded at its next start.
void release(int node) {
    const auto r = client({"admin", url(node), "/_kythira/sns/v1/membership/release"});
    BOOST_TEST_REQUIRE(r.code == 0, "releasing " << node << ": " << r.out);
}

/// Moves data node `node`'s publish log in place: to its disk ("local") or
/// to a volume on segment node `segment_node`.
///
/// Tried again for up to two minutes: the data node may never have dialled
/// the segment node, or the segment node was just restarted, and under
/// rootless Podman aardvark-dns can answer no lookup for 40 s or more
/// after one of a name that is gone (bounded_resolver.hpp). While the
/// lookup runs, every volume call fails at once and the move is refused
/// with "volume ... is unreachable"; three tries 5 s apart (15 s) were
/// not enough once seg-3 had just been killed and started again. A
/// refused move changes nothing, the lookup goes on in the background,
/// and the next attempt dials what it found.
void move_store(int node, const std::string& to, const std::string& segment_node = {}) {
    std::vector<std::string> args{"store", url(node), to};
    if (!segment_node.empty()) {
        args.push_back(segment_node);
    }
    const auto deadline = std::chrono::steady_clock::now() + 120s;
    os::CmdResult r;
    while (true) {
        r = client(args);
        if (r.code == 0) {
            BOOST_TEST_MESSAGE(now() << " publish log of " << node << " moved to " << to);
            return;
        }
        BOOST_TEST_MESSAGE(now() << " moving " << node << "'s publish log: " << r.out);
        if (std::chrono::steady_clock::now() >= deadline) {
            break;
        }
        std::this_thread::sleep_for(5s);
    }
    BOOST_TEST_REQUIRE(r.code == 0, "moving " << node << "'s publish log: " << r.out);
}

void let_run(std::chrono::seconds s) {
    std::this_thread::sleep_for(s);
}

void dump_logs() {
    const auto r = os::real_exec(compose_cmd({"logs", "--no-color", "--tail", "100"}));
    std::cerr << "---- compose logs ----\n" << r.out << "\n----------------------\n";
    const auto l = os::real_exec({os::container_runtime(), "logs", "--tail", "50", k_load});
    std::cerr << "---- load ----\n" << l.out << "\n--------------\n";
}

struct stack_fixture {
    stack_fixture() {
        os::try_exec(os::real_exec, {os::container_runtime(), "rm", "-f", k_load});
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
        try {
            up({"sqs", "sns-1", "sns-2", "sns-3"});
        } catch (...) {
            dump_logs();
            throw;
        }
    }
    ~stack_fixture() {
        const auto& results = boost::unit_test::results_collector.results(
            boost::unit_test::framework::current_test_case().p_id);
        if (!results.passed() || std::getenv("KYTHIRA_SNS_KEEP_LOGS") != nullptr) {
            dump_logs();
        }
        os::try_exec(os::real_exec, {os::container_runtime(), "rm", "-f", k_load});
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
    }
    stack_fixture(const stack_fixture&) = delete;
    stack_fixture& operator=(const stack_fixture&) = delete;
    stack_fixture(stack_fixture&&) = delete;
    stack_fixture& operator=(stack_fixture&&) = delete;
};

/// The load's summary line, after a SIGTERM and its drain.
boost::json::object stop_load() {
    run_checked({os::container_runtime(), "kill", "-s", "TERM", k_load});
    const auto code = os::real_exec({os::container_runtime(), "wait", k_load});
    const auto logs = os::real_exec({os::container_runtime(), "logs", k_load});
    BOOST_TEST_MESSAGE("load exited " << code.out << logs.out);
    const auto at = logs.out.rfind("{\"sent_standard\"");
    BOOST_TEST_REQUIRE(at != std::string::npos, "no summary from the load: " << logs.out);
    const auto end = logs.out.find('\n', at);
    boost::system::error_code ec;
    auto v = boost::json::parse(logs.out.substr(at, end == std::string::npos ? end : end - at), ec);
    BOOST_TEST_REQUIRE((!ec && v.is_object()), "unreadable summary: " << logs.out.substr(at));
    return v.as_object();
}

/// Starts the load and waits until it has its topics and subscriptions.
void start_load() {
    up({"load"});
    for (int i = 0;; ++i) {
        const auto l = os::real_exec({os::container_runtime(), "logs", k_load});
        if (l.out.find("ready") != std::string::npos) {
            break;
        }
        BOOST_TEST_REQUIRE(i < 120, "the load did not start: " << l.out);
        std::this_thread::sleep_for(1s);
    }
}

/// Every acknowledged publish arrived, FIFO groups in order, under load
/// all along, and few delivered twice.
void check_summary(const boost::json::object& summary) {
    BOOST_TEST_MESSAGE("summary: " << boost::json::serialize(summary));
    BOOST_TEST(summary.at("problems").as_array().empty());
    // Enough traffic that every step ran under load.
    BOOST_TEST(summary.at("sent_standard").to_number<std::int64_t>() > 300);
    BOOST_TEST(summary.at("sent_fifo").to_number<std::int64_t>() > 300);
    // At least once, but not over and over: a kill delivers a pass or two
    // again, never the log. A worker that delivers again on every pass
    // while its commits go unanswered, or that reads its cursors from a
    // replica left behind, shows as thousands here.
    const auto sent = summary.at("sent_standard").to_number<std::int64_t>();
    BOOST_TEST(summary.at("duplicates_sqs").to_number<std::int64_t>() < sent / 10);
    BOOST_TEST(summary.at("duplicates_http").to_number<std::int64_t>() < sent / 10);
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_whole_path_survives_a_node_kill_in_every_layer) {
    stack_fixture stack;
    wait_for({url(1), url(2), url(3), "http://sqs:9324"});

    // The load runs from here to the end, on whichever nodes answer. It
    // creates the topics, queues and subscriptions, then says "ready".
    start_load();
    let_run(10s);

    // ---- Co-located to split -------------------------------------------
    const std::vector<int> first{1, 2, 3, 4, 5, 6};
    up({"seg-1", "seg-2", "seg-3"});
    up({"sns-4", "sns-5", "sns-6"});
    up({"dl-1", "dl-2", "fe-1", "fe-2", "gw-1", "gw-2"});
    wait_for({url("gw-1"), url("gw-2")});

    evacuate(2, 1, 4, first);
    release(1);
    // The data layer: a new replica, a voter now, killed and restarted.
    kill_and_restart(service(4));
    let_run(10s);
    evacuate(3, 2, 5, first);
    release(2);
    // The front-end layer, with gateways relaying to it.
    kill_and_restart("fe-1");
    let_run(10s);
    // The segment layer: a data node's publish log volume goes away a while.
    kill_and_restart("seg-2");
    let_run(10s);
    evacuate(4, 3, 6, first);
    release(3);

    stop({"sns-1", "sns-2", "sns-3"});
    // Only the split layers serve now: the gateway and delivery layers.
    let_run(10s);
    kill_and_restart("gw-1");
    let_run(10s);
    kill_and_restart("dl-1");
    let_run(10s);

    // ---- Split back to co-located --------------------------------------
    const std::vector<int> back{4, 5, 6, 7, 8, 9};
    up({"sns-7", "sns-8", "sns-9"});
    evacuate(5, 4, 7, back);
    release(4);
    // A new co-located node, voting now.
    kill_and_restart(service(7));
    let_run(10s);
    evacuate(6, 5, 8, back);
    release(5);
    evacuate(7, 6, 9, back);
    release(6);
    wait_for({url(7), url(8), url(9)});

    stop({"gw-1", "gw-2"});
    let_run(10s);
    stop({"fe-1", "fe-2", "dl-1", "dl-2", "sns-4", "sns-5", "sns-6"});
    stop({"seg-1", "seg-2", "seg-3"});
    let_run(15s);

    check_summary(stop_load());
}

BOOST_AUTO_TEST_CASE(the_path_stops_and_reverses_midway) {
    // Halfway from co-located to split, the move turns round: two of the
    // three founders have handed their seats to data nodes on volumes when
    // the path goes back, the released founders rejoining and taking their
    // seats again. On the way, a co-located node's publish log moves in
    // place to a volume and back (the other way of moving the log), with
    // its segment node killed while the log is there.
    stack_fixture stack;
    wait_for({url(1), url(2), url(3), "http://sqs:9324"});
    start_load();
    let_run(10s);

    const std::vector<int> data{1, 2, 3, 4, 5, 6};
    up({"seg-1", "seg-2", "seg-3"});
    up({"sns-4", "sns-5"});
    up({"dl-1", "dl-2", "fe-1", "fe-2", "gw-1", "gw-2"});
    wait_for({url("gw-1"), url("gw-2")});

    evacuate(2, 1, 4, data);
    release(1);
    kill_and_restart("dl-2");
    let_run(10s);
    evacuate(3, 2, 5, data);
    release(2);
    kill_and_restart("fe-2");
    let_run(10s);

    // ---- Stop, and back --------------------------------------------------
    // A released founder discards its replica at its next start and waits
    // to be added again, as a joining node does.
    for (const auto* svc : {"sns-1", "sns-2"}) {
        BOOST_TEST_MESSAGE(now() << " restarting " << svc);
        run_checked(compose_cmd({"restart", "-t", "40", svc}));
    }
    wait_for({url(1), url(2)});
    evacuate(3, 5, 2, data);
    release(5);
    kill_and_restart(service(2));
    let_run(10s);
    evacuate(3, 4, 1, data);
    release(4);

    // ---- The publish log in place ----------------------------------------
    move_store(3, "volume", "23");
    kill_and_restart("seg-3");
    let_run(15s);
    move_store(3, "local");
    let_run(10s);

    stop({"gw-1", "gw-2"});
    let_run(10s);
    stop({"fe-1", "fe-2", "dl-1", "dl-2", "sns-4", "sns-5"});
    stop({"seg-1", "seg-2", "seg-3"});
    let_run(15s);

    check_summary(stop_load());
}
