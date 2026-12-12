// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The S3 migration path in containers (.kiro/specs/s3-compatible-storage/
// task 20, Requirements 16.1-16.4 and 17.4). services/s3/tests/docker/
// compose.yml starts three co-located s3_gateway_node containers with the
// index on Raft, addressed by service name only. Under whichever runtime the
// harness selects (Docker or rootless Podman), with s3_migration_path_test's
// workload running throughout (PUT, read after write, overwrites, reads,
// list and multipart, through s3_path_load.py), the case walks the whole
// path, each step bracketed by an upload started before it and completed
// after it and presigned URLs issued before it and used after it:
//
//   * the blobs out: three blob nodes start and a placement move puts every
//     chunk on the pool;
//   * the stateless layers out: two front ends and two gateways start and
//     clients move onto the gateways (the co-located listeners drained);
//   * the metadata out: three metadata nodes join the index group, each by
//     an evacuation of a co-located member, and the co-located nodes stop,
//     leaving the four-way split;
//   * and back in reverse: three new co-located nodes join, the metadata
//     nodes are evacuated onto them and stop (the new members restarted one
//     at a time to name only each other), clients move onto them and the
//     gateways and front ends stop, and a placement move brings the chunks
//     back to the group's replicas before the pool stops;
//
// killing one node of every layer with SIGKILL on the way: a gateway and a
// front end while clients go through them, a blob node during the move to
// the pool, a new metadata member between evacuations, and on the way back
// a new co-located member. Each comes back from its volume and the path
// carries on. At the end every acknowledged object reads back byte for byte
// and is listed, and the workload saw no violation of Requirement 16.4.

#define BOOST_TEST_MODULE s3_path_scenario_test
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <boost/json.hpp>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <future>
#include <initializer_list>
#include <iostream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
namespace os = docker_chaos::os;

namespace {

constexpr const char* k_load = "kythira-s3-scenario-load";
constexpr const char* k_tool = "/usr/local/bin/s3_path_load.py";

std::string compose_file() {
    const char* env = std::getenv("KYTHIRA_S3_COMPOSE_FILE");
    if ((env != nullptr) && (*env != 0)) {
        return env;
    }
    return "services/s3/tests/docker/compose.yml";
}

std::vector<std::string> compose_cmd(std::initializer_list<std::string> args) {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file(), "--profile", "split", "--profile", "back",
                           "--profile", "clients"});
    cmd.insert(cmd.end(), args);
    return cmd;
}

std::string run_checked(const std::vector<std::string>& cmd) {
    return os::checked_exec(os::real_exec, cmd);
}

/// The tool in a one-off clients container (before the load runs).
void client(std::initializer_list<std::string> args) {
    auto cmd = compose_cmd({"run", "--rm", "-T", "clients", k_tool});
    cmd.insert(cmd.end(), args);
    const auto r = os::real_exec(cmd);
    BOOST_TEST_MESSAGE(r.out);
    BOOST_TEST_REQUIRE(r.code == 0, "s3_path_load.py failed: " << r.out);
}

/// The tool in the load's container: a command to the running load
/// (`ctl`), or an admin call from beside it.
std::string tool(std::initializer_list<std::string> args) {
    std::vector<std::string> cmd{os::container_runtime(), "exec", k_load, "python3", k_tool};
    cmd.insert(cmd.end(), args);
    const auto r = os::real_exec(cmd);
    BOOST_TEST_MESSAGE(r.out);
    BOOST_TEST_REQUIRE(r.code == 0, "s3_path_load.py failed: " << r.out);
    return r.out;
}

void up(std::initializer_list<std::string> services) {
    auto cmd = compose_cmd({"up", "-d", "--no-deps"});
    cmd.insert(cmd.end(), services);
    run_checked(cmd);
}

void stop(std::initializer_list<std::string> services) {
    auto cmd = compose_cmd({"stop", "-t", "40"});
    cmd.insert(cmd.end(), services);
    run_checked(cmd);
}

/// SIGKILL, a pause, and a start: the node comes back from its volume.
void kill_and_restart(const std::string& svc, std::chrono::seconds down = 5s) {
    BOOST_TEST_MESSAGE("killing " << svc);
    run_checked(compose_cmd({"kill", "-s", "SIGKILL", svc}));
    std::this_thread::sleep_for(down);
    run_checked(compose_cmd({"start", svc}));
}

void let_run(std::chrono::seconds s) {
    std::this_thread::sleep_for(s);
}

void dump_logs() {
    const auto r = os::real_exec(compose_cmd({"logs", "--no-color", "--tail", "80"}));
    std::cerr << "---- compose logs ----\n" << r.out << "\n----------------------\n";
    const auto l = os::real_exec({os::container_runtime(), "logs", "--tail", "80", k_load});
    std::cerr << "---- load ----\n" << l.out << "\n--------------\n";
}

struct stack_fixture {
    stack_fixture() {
        os::try_exec(os::real_exec, {os::container_runtime(), "rm", "-f", k_load});
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
        try {
            client({"pki", "/pki"});
            up({"s3-1", "s3-2", "s3-3"});
        } catch (...) {
            dump_logs();
            throw;
        }
    }
    ~stack_fixture() {
        const auto& results = boost::unit_test::results_collector.results(
            boost::unit_test::framework::current_test_case().p_id);
        if (!results.passed() || std::getenv("KYTHIRA_S3_KEEP_LOGS") != nullptr) {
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

/// A step of the path: an upload and presigned URLs held across it, then
/// checked (s3_path_load.py ctl hold / release).
template<typename Fn> void step(const std::string& name, Fn&& fn) {
    BOOST_TEST_MESSAGE("---- " << name);
    tool({"ctl", "hold", name});
    std::forward<Fn>(fn)();
    tool({"ctl", "release", name});
}

/// The load's summary, after it stops and verifies everything.
boost::json::object stop_load() {
    const auto out = tool({"ctl", "stop"});
    const auto at = out.find('{');
    BOOST_TEST_REQUIRE(at != std::string::npos, "no summary from the load: " << out);
    boost::system::error_code ec;
    auto v = boost::json::parse(out.substr(at), ec);
    BOOST_TEST_REQUIRE((!ec && v.is_object()), "unreadable summary: " << out.substr(at));
    return v.as_object();
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_whole_path_survives_a_node_kill_in_every_layer) {
    stack_fixture stack;
    client({"members", "s3-1", "s3-2", "s3-3"});
    client({"api", "s3-1:9000", "s3-2:9000", "s3-3:9000"});
    client({"bucket", "s3-1:9000"});

    // The load runs from here to the end, through whichever nodes serve
    // clients.
    run_checked(compose_cmd({"run", "-d", "--name", k_load, "clients", k_tool, "run", "s3-1:9000",
                             "s3-2:9000", "s3-3:9000"}));
    for (int i = 0;; ++i) {
        const auto l = os::real_exec({os::container_runtime(), "logs", k_load});
        if (l.out.find("ready") != std::string::npos) {
            break;
        }
        BOOST_TEST_REQUIRE(i < 60, "the load did not start: " << l.out);
        std::this_thread::sleep_for(1s);
    }
    let_run(10s);

    // ---- Co-located to the four-way split ------------------------------
    // The blobs first: the split's front ends take their metadata endpoints
    // as co-located placement's replicas, so they serve only while the
    // chunks are on the pool (compose.yml).
    step("blobs-out", [] {
        up({"b-1", "b-2", "b-3"});
        // The blob layer: one pool node killed while the move copies chunks
        // onto it (three copies, write quorum two). No Boost.Test call on
        // this thread: it is not thread safe. A failure comes back through
        // get().
        auto killer = std::async(std::launch::async, [] {
            std::this_thread::sleep_for(4s);
            std::cerr << "killing b-2\n";
            run_checked(compose_cmd({"kill", "-s", "SIGKILL", "b-2"}));
            std::this_thread::sleep_for(5s);
            run_checked(compose_cmd({"start", "b-2"}));
        });
        tool({"placement", "s3-1,s3-2,s3-3", "pool"});
        killer.get();
        let_run(10s);
    });

    step("stateless-layers-out", [] {
        up({"fe-1", "fe-2", "gw-1", "gw-2"});
        tool({"api", "gw-1:9000", "gw-2:9000"});
        tool({"ctl", "endpoints", "gw-1:9000,gw-2:9000"});
        let_run(10s);
        // The gateway layer, then the front-end layer behind it.
        kill_and_restart("gw-1");
        let_run(10s);
        kill_and_restart("fe-1");
        tool({"api", "gw-1:9000"});
        let_run(10s);
    });

    step("metadata-out", [] {
        up({"s3-4", "s3-5", "s3-6"});
        tool({"evacuate", "s3-1,s3-2,s3-3", "s3-1", "s3-4"});
        // The metadata layer: a new member, a voter now.
        kill_and_restart("s3-4");
        tool({"members", "s3-4"});
        let_run(10s);
        tool({"evacuate", "s3-2,s3-3,s3-4", "s3-2", "s3-5"});
        tool({"evacuate", "s3-3,s3-4,s3-5", "s3-3", "s3-6"});
        stop({"s3-1", "s3-2", "s3-3"});
        tool({"members", "s3-4", "s3-5", "s3-6"});
        let_run(10s);
    });
    tool({"ctl", "verify", "four-way split"});

    // ---- The four-way split back to co-located, in reverse -------------
    step("metadata-in", [] {
        up({"s3-7", "s3-8", "s3-9"});
        tool({"evacuate", "s3-4,s3-5,s3-6", "s3-4", "s3-7"});
        // A new co-located member, voting now.
        kill_and_restart("s3-7");
        tool({"members", "s3-7"});
        let_run(10s);
        tool({"evacuate", "s3-5,s3-6,s3-7", "s3-5", "s3-8"});
        tool({"evacuate", "s3-6,s3-7,s3-8", "s3-6", "s3-9"});
        tool({"members", "s3-7", "s3-8", "s3-9"});
        // Each new member restarted, one at a time, naming only the group's
        // members now (compose.yml): their sweepers list every member's
        // chunks, and the metadata nodes that left have none to list. The
        // clients still go through the gateways.
        ::setenv("S3_BACK_RAFT_PEERS", "7=s3-7:7000,8=s3-8:7000,9=s3-9:7000", 1);
        ::setenv("S3_BACK_METADATA_ENDPOINTS",
                 "7=https://s3-7:9443,8=https://s3-8:9443,9=https://s3-9:9443", 1);
        for (const auto* svc : {"s3-7", "s3-8", "s3-9"}) {
            run_checked(
                compose_cmd({"up", "-d", "--no-deps", "--force-recreate", "-t", "40", svc}));
            tool({"members", svc});
        }
        stop({"s3-4", "s3-5", "s3-6"});
        let_run(10s);
    });

    step("stateless-layers-in", [] {
        tool({"api", "s3-7:9000", "s3-8:9000", "s3-9:9000"});
        tool({"ctl", "endpoints", "s3-7:9000,s3-8:9000,s3-9:9000"});
        stop({"gw-1", "gw-2"});
        stop({"fe-1", "fe-2"});
        let_run(10s);
    });

    step("blobs-in", [] {
        // The chunks back onto the group's replicas, then the pool stops.
        tool({"placement", "s3-7,s3-8,s3-9", "co_located"});
        stop({"b-1", "b-2", "b-3"});
        let_run(15s);
    });

    const auto summary = stop_load();
    BOOST_TEST_MESSAGE("summary: " << boost::json::serialize(summary));
    BOOST_TEST(summary.at("problems").as_array().empty());
    // Enough traffic that every step ran under load.
    const auto& counts = summary.at("counts").as_object();
    BOOST_TEST(counts.at("put").to_number<std::int64_t>() > 200);
    BOOST_TEST(counts.at("multipart").to_number<std::int64_t>() > 5);
}
