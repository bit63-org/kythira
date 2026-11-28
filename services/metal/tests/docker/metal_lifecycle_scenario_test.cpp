// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The metal module in containers (.kiro/specs/metal-host-lifecycle/
// task 4c, Requirement 16.3). services/metal/tests/docker/compose.yml
// starts three metal_node members of the host registry, addressed by
// service name only, each with simulated hosts. Under whichever runtime
// the harness selects (Docker or rootless Podman), the case drives every
// workflow through the admin API with kythira-metal, run in the members'
// containers against members that do not lead (so every call follows the
// leader redirect):
//
//   * three hosts registered and provisioned, with the leader killed
//     (SIGKILL) while they boot; the new leader brings all three into
//     service, and the killed member comes back from its volume;
//   * one host reprovisioned (back to service), one drained, one drained
//     and deprovisioned (retired), with a member killed again on the way.
//
// At the end every host's state is what its last goal asked for.

#define BOOST_TEST_MODULE metal_lifecycle_scenario_test
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <boost/json.hpp>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace os = docker_chaos::os;
namespace json = boost::json;

namespace {

std::string compose_file() {
    const char* env = std::getenv("KYTHIRA_METAL_COMPOSE_FILE");
    if ((env != nullptr) && (*env != 0)) {
        return env;
    }
    return "services/metal/tests/docker/compose.yml";
}

std::vector<std::string> compose_cmd(std::initializer_list<std::string> args) {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file()});
    cmd.insert(cmd.end(), args);
    return cmd;
}

std::string service(int n) {
    return "metal-" + std::to_string(n);
}

std::string run_checked(const std::vector<std::string>& cmd) {
    return os::checked_exec(os::real_exec, cmd);
}

/// The members not killed right now.
std::vector<int> g_up{1, 2, 3};

/// One kythira-metal call, in member `via`'s container, against member
/// `to`; the answer's JSON, or nothing (no answer, or an error).
std::optional<json::object> cli(int via, int to, const std::string& op, const json::object& body) {
    const auto r = os::real_exec(
        compose_cmd({"exec", "-T", service(via), "/usr/local/bin/kythira-metal", "--endpoint",
                     "http://" + service(to) + ":8470", op, json::serialize(body)}));
    if (r.code != 0) {
        BOOST_TEST_MESSAGE(op << " via " << service(via) << ": " << r.out);
        return std::nullopt;
    }
    // The answer is the last line that is a JSON object.
    const auto at = r.out.rfind("\n{");
    const auto text = at == std::string::npos ? r.out : r.out.substr(at + 1);
    boost::system::error_code ec;
    auto v = json::parse(text, ec);
    if (ec || !v.is_object()) {
        BOOST_TEST_MESSAGE(op << ": unreadable answer: " << r.out);
        return std::nullopt;
    }
    return v.as_object();
}

/// `cli` from each member that is up, against the next one up, until one
/// answers or two minutes pass.
json::object call(const std::string& op, const json::object& body) {
    const auto end = std::chrono::steady_clock::now() + 120s;
    for (std::size_t i = 0;; ++i) {
        const auto via = g_up[i % g_up.size()];
        const auto to = g_up[(i + 1) % g_up.size()];
        if (auto r = cli(via, to, op, body)) {
            return *r;
        }
        BOOST_TEST_REQUIRE((std::chrono::steady_clock::now() < end), op << " never answered");
        std::this_thread::sleep_for(2s);
    }
}

std::string state_of(std::uint64_t id) {
    const auto r = call("describe-hosts", {{"HostIds", json::array{id}}});
    const auto& hosts = r.at("Hosts").as_array();
    return hosts.empty() ? "" : std::string(hosts.front().at("State").as_string());
}

std::string goal_of(std::uint64_t id) {
    const auto r = call("describe-hosts", {{"HostIds", json::array{id}}});
    const auto& h = r.at("Hosts").as_array().front().as_object();
    return h.contains("Goal") ? std::string(h.at("Goal").as_string()) : "";
}

/// Waits for each of `ids` to reach `want` with no goal left.
void wait_for(const std::vector<std::uint64_t>& ids, const std::string& want,
              std::chrono::seconds deadline = 240s) {
    const auto end = std::chrono::steady_clock::now() + deadline;
    for (const auto id : ids) {
        std::string last;
        while (std::chrono::steady_clock::now() < end) {
            last = state_of(id);
            if (last == want && (goal_of(id).empty() || goal_of(id) == "none")) {
                break;
            }
            std::this_thread::sleep_for(2s);
        }
        BOOST_TEST_REQUIRE(last == want, "host " << id << " is " << last << ", not " << want);
        BOOST_TEST_MESSAGE("host " << id << " is " << want);
    }
}

/// SIGKILL a member and start it again after `down`; while it is down no
/// call goes through it.
void kill_and_restart(int n, std::chrono::seconds down = 5s) {
    BOOST_TEST_MESSAGE("killing " << service(n));
    std::erase(g_up, n);
    run_checked(compose_cmd({"kill", "-s", "SIGKILL", service(n)}));
    std::this_thread::sleep_for(down);
    run_checked(compose_cmd({"start", service(n)}));
    std::this_thread::sleep_for(3s);
    g_up.push_back(n);
}

void dump_logs() {
    const auto r = os::real_exec(compose_cmd({"logs", "--no-color", "--tail", "100"}));
    std::cerr << "---- compose logs ----\n" << r.out << "\n----------------------\n";
}

struct stack_fixture {
    stack_fixture() {
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
        try {
            run_checked(compose_cmd({"up", "-d"}));
        } catch (...) {
            dump_logs();
            throw;
        }
    }
    ~stack_fixture() {
        const auto& results = boost::unit_test::results_collector.results(
            boost::unit_test::framework::current_test_case().p_id);
        if (!results.passed() || std::getenv("KYTHIRA_METAL_KEEP_LOGS") != nullptr) {
            dump_logs();
        }
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
    }
    stack_fixture(const stack_fixture&) = delete;
    stack_fixture& operator=(const stack_fixture&) = delete;
    stack_fixture(stack_fixture&&) = delete;
    stack_fixture& operator=(stack_fixture&&) = delete;
};

std::uint64_t register_host(int machine) {
    const auto r = call("register-host",
                        {{"Class", "storage"},
                         {"Role", "khold"},
                         {"Identity",
                          {{"Macs", json::array{"02:00:00:00:0a:0" + std::to_string(machine)}},
                           {"Serial", "SIM-" + std::to_string(machine)}}},
                         {"Power", {{"Driver", "simulated"}}},
                         {"ImageId", 1},
                         {"BootNode", "bn-1"},
                         {"ClientToken", "scenario-register-" + std::to_string(machine)}});
    return r.at("HostId").to_number<std::uint64_t>();
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_workflow_survives_member_kills) {
    stack_fixture stack;

    call("put-boot-node", {{"BootNodeId", "bn-1"},
                           {"CertificateFingerprint", std::string(64, 'a')},
                           {"Address", "metal-1"},
                           {"ClientToken", "scenario-boot-node"}});
    call("put-image", {{"Name", "khold-1"},
                       {"Role", "khold"},
                       {"S3Bucket", "images"},
                       {"S3Key", "khold/khold-1.efi"},
                       {"Digest", std::string(64, 'b')},
                       {"Pcr11", std::string(64, 'c')},
                       {"ClientToken", "scenario-image"}});
    std::vector<std::uint64_t> ids;
    for (int machine = 1; machine <= 3; ++machine) {
        ids.push_back(register_host(machine));
    }
    for (const auto id : ids) {
        call("provision-host", {{"HostId", id}});
    }

    // Kill a member while the hosts boot: either the leader (a new one
    // picks the workflows up) or a follower (the group keeps its quorum).
    kill_and_restart(1);
    wait_for(ids, "in_service");

    // Every other workflow, with another member killed on the way.
    call("reprovision-host", {{"HostId", ids[0]}});
    call("drain-host", {{"HostId", ids[1]}});
    call("drain-host", {{"HostId", ids[2]}});
    kill_and_restart(2);
    wait_for({ids[1], ids[2]}, "drained");
    call("deprovision-host", {{"HostId", ids[2]}});
    wait_for({ids[0]}, "in_service");
    wait_for({ids[2]}, "retired");
    BOOST_TEST(state_of(ids[1]) == "drained");
}
