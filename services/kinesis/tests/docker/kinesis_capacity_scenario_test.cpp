// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Front ends scaled through the quorum manager under load
// (.kiro/specs/kinesis-independent-layers/ tasks 11 and 12, Requirements
// 10.1-10.5), on containers from capacity-compose.yml.
//
// Three data nodes hold the layer membership group and run the capacity
// loop over the front ends; two front ends and a gateway alone find each
// other through the group, with no list of the layer below. A steady
// PutRecord load through the gateway, above the loop's high mark per front
// end, makes the group's leader create a third front end through the
// container API; the gateway starts handing it calls. The load then drops
// below the low mark: the leader drains one front end through the group
// (the gateway stops choosing it, it finishes its calls and says so) and
// only then removes its container. The load client makes every call once,
// with no SDK retries, and not one fails through either change. A leak
// audit checks nothing the run created is left.
//
// Runtime-neutral (CLAUDE.md): `container_runtime()` and `compose_prefix()`
// (tests/docker_chaos/os_faults.hpp) run every command, and under rootless
// Podman the container API is Podman's own socket, behind
// container-api-proxy.

#define BOOST_TEST_MODULE kinesis_capacity_scenario_test
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <boost/json.hpp>

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace os = docker_chaos::os;
namespace json = boost::json;

namespace {

auto compose_file() -> std::string {
    const char* env = std::getenv("KYTHIRA_KINESIS_CAPACITY_COMPOSE_FILE");
    if ((env != nullptr) && (*env != 0)) {
        return env;
    }
    return "services/kinesis/tests/docker/capacity-compose.yml";
}

auto cluster_name() -> std::string {
    return "kcap" + std::to_string(::getpid());
}

auto compose_cmd(const std::vector<std::string>& args) -> std::vector<std::string> {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file(), "-p", cluster_name()});
    cmd.insert(cmd.end(), args.begin(), args.end());
    return cmd;
}

/// The last JSON object in `out` (compose prints other lines around it).
auto last_json(const std::string& out) -> std::optional<json::object> {
    for (auto end = out.rfind('}'); end != std::string::npos;
         end = end == 0 ? std::string::npos : out.rfind('}', end - 1)) {
        int depth = 0;
        for (auto i = static_cast<std::ptrdiff_t>(end); i >= 0; --i) {
            const char c = out[static_cast<std::size_t>(i)];
            depth += c == '}' ? 1 : (c == '{' ? -1 : 0);
            if (depth == 0) {
                boost::system::error_code ec;
                auto v = json::parse(
                    out.substr(static_cast<std::size_t>(i), end - static_cast<std::size_t>(i) + 1),
                    ec);
                if (!ec && v.is_object()) {
                    return v.as_object();
                }
                break;
            }
        }
    }
    return std::nullopt;
}

/// One run's cluster: up in the constructor; down, with the containers the
/// loop made, in the destructor.
struct cluster {
    cluster() {
        ::setenv("CAPACITY_CLUSTER", cluster_name().c_str(), 1);
        if (std::getenv("CONTAINER_SOCKET") == nullptr && os::container_runtime() == "podman") {
            auto out = os::checked_exec(
                os::real_exec, {"podman", "info", "--format", "{{.Host.RemoteSocket.Path}}"});
            while (!out.empty() && (out.back() == '\n' || out.back() == ' ')) {
                out.pop_back();
            }
            ::setenv("CONTAINER_SOCKET", out.c_str(), 1);
        }
        teardown();
        os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "--build"}));
    }
    ~cluster() {
        try {
            teardown();
        } catch (...) {  // NOLINT(bugprone-empty-catch): best effort
        }
    }
    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    static void teardown() {
        // The loop's containers first: compose never made them, and one left
        // on the network keeps `down` from removing it.
        for (const auto& id : labelled()) {
            os::try_exec(os::real_exec, {os::container_runtime(), "rm", "--force", id});
        }
        os::try_exec(os::real_exec, compose_cmd({"--profile", "clients", "down", "--volumes",
                                                 "--remove-orphans"}));
        os::try_exec(os::real_exec, {os::container_runtime(), "network", "rm",
                                     "kythira-" + cluster_name() + "-net"});
    }

    /// Every container carrying this run's cluster label: the front ends.
    [[nodiscard]] static auto labelled() -> std::vector<std::string> {
        const auto r =
            os::real_exec({os::container_runtime(), "ps", "--all", "--format", "{{.Names}}",
                           "--filter", "label=kythira.cluster=" + cluster_name()});
        std::vector<std::string> out;
        std::istringstream in(r.out);
        for (std::string line; std::getline(in, line);) {
            if (!line.empty()) {
                out.push_back(line);
            }
        }
        return out;
    }

    static void dump_logs() {
        auto r = os::real_exec(compose_cmd({"logs", "--no-color", "--tail", "300"}));
        std::cerr << "---- compose logs ----\n" << r.out << "\n";
        for (const auto& name : labelled()) {
            auto l = os::real_exec({os::container_runtime(), "logs", "--tail", "200", name});
            std::cerr << "---- " << name << " ----\n" << l.out << "\n";
        }
        // The loop runs on the data nodes, whose Raft apply lines push its
        // decisions out of any tail: every capacity and membership line,
        // warning and error from the whole log.
        for (const std::string node : {"kin-1", "kin-2", "kin-3"}) {
            auto l = os::real_exec(compose_cmd({"logs", "--no-color", node}));
            std::cerr << "---- " << node << " (capacity, membership, warnings) ----\n";
            std::istringstream in(l.out);
            for (std::string line; std::getline(in, line);) {
                if (line.find("capacity") != std::string::npos ||
                    line.find("membership") != std::string::npos ||
                    line.find("WARNING") != std::string::npos ||
                    line.find("ERROR") != std::string::npos) {
                    std::cerr << line << '\n';
                }
            }
        }
    }
};

/// The member list as a data node's admin listing shows it.
struct member_view {
    std::string _id;
    std::string _roles;
    int _drain = 0;  // 0 serving, 1 draining, 2 drained
    double _rps = 0;
};

auto members(const std::string& node = "kin-1") -> std::optional<std::vector<member_view>> {
    const auto r = os::real_exec(compose_cmd(
        {"exec", "-T", node, "/usr/local/bin/kinesis_gateway_node", "--admin", "GET", "cluster"}));
    const auto j = last_json(r.out);
    if (r.code != 0 || !j || !j->contains("members")) {
        return std::nullopt;
    }
    std::vector<member_view> out;
    for (const auto& v : j->at("members").as_array()) {
        const auto& m = v.as_object();
        member_view e;
        e._id = std::string(m.at("id").as_string());
        e._roles = std::string(m.at("roles").as_string());
        e._drain = static_cast<int>(m.at("drain").to_number<std::int64_t>());
        e._rps = m.at("load").as_object().at("rps").to_number<double>();
        out.push_back(std::move(e));
    }
    return out;
}

auto front_ends(const std::vector<member_view>& all) -> std::vector<member_view> {
    std::vector<member_view> out;
    for (const auto& m : all) {
        if (m._roles == "front_end") {
            out.push_back(m);
        }
    }
    return out;
}

auto describe(const std::vector<member_view>& all) -> std::string {
    std::ostringstream o;
    for (const auto& m : all) {
        o << m._id << '(' << m._roles << " drain=" << m._drain << " rps=" << m._rps << ") ";
    }
    return o.str();
}

auto wait_for(const std::function<bool()>& pred, std::chrono::seconds limit) -> bool {
    const auto until = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < until) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(2s);
    }
    return pred();
}

/// kinesis_e2e.py in the clients image.
auto client(const std::vector<std::string>& args) -> os::CmdResult {
    auto cmd = compose_cmd({"--profile", "clients", "run", "--rm", "-T", "load"});
    cmd.insert(cmd.end(), args.begin(), args.end());
    return os::real_exec(cmd);
}

/// A steady load on its own thread, and what it reported once done.
struct load_run {
    std::thread _thread;
    os::CmdResult _result;

    load_run(double rate, int seconds, const std::string& tag) {
        _thread = std::thread([this, rate, seconds, tag] {
            _result = client({"steady-load", "--endpoint", "http://gw:4567", "--stream", "cap",
                              "--rate", std::to_string(rate), "--seconds", std::to_string(seconds),
                              "--threads", "4", "--tag", tag});
        });
    }
    ~load_run() {
        if (_thread.joinable()) {
            _thread.join();
        }
    }
    load_run(const load_run&) = delete;
    auto operator=(const load_run&) -> load_run& = delete;

    auto finish() -> json::object {
        _thread.join();
        auto j = last_json(_result.out);
        BOOST_REQUIRE_MESSAGE(j.has_value(), "the load client printed no result (exit "
                                                 << _result.code << "):\n"
                                                 << _result.out);
        return *j;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(front_ends_scale_up_and_down_under_load_without_a_failed_request,
                     *boost::unit_test::timeout(1500)) {
    bool passed = false;
    {
        cluster c;
        struct on_exit {
            bool& ok;
            ~on_exit() {
                if (!ok || std::getenv("KYTHIRA_KINESIS_KEEP_LOGS") != nullptr) {
                    cluster::dump_logs();
                }
            }
        } dump{passed};

        // 1. Every node in the group: three data nodes, two front ends and
        //    the gateway, all announced and reporting.
        std::optional<std::vector<member_view>> seen;
        BOOST_REQUIRE_MESSAGE(wait_for(
                                  [&] {
                                      seen = members();
                                      return seen && seen->size() == 6;
                                  },
                                  180s),
                              "the group never listed six members: "
                                  << (seen ? describe(*seen) : std::string("no answer")));

        const auto created =
            client({"create", "--endpoint", "http://gw:4567", "--stream", "cap", "--shards", "2"});
        BOOST_REQUIRE_MESSAGE(created.code == 0, created.out);

        // 2. Sustained load above the high mark (20 per front end per
        //    second): the leader adds a third front end, which the gateway
        //    starts handing calls.
        {
            load_run heavy(80.0, 180, "up");
            const bool scaled = wait_for(
                [&] {
                    seen = members();
                    if (!seen) {
                        return false;
                    }
                    const auto fe = front_ends(*seen);
                    return fe.size() == 3 &&
                           std::any_of(fe.begin(), fe.end(), [](const member_view& m) {
                               return m._id != "11" && m._id != "12" && m._rps > 1.0;
                           });
                },
                170s);
            BOOST_REQUIRE_MESSAGE(
                scaled, "no third front end took calls: " << (seen ? describe(*seen)
                                                                   : std::string("no answer")));
            BOOST_TEST_MESSAGE("scaled out: " << describe(*seen));
            BOOST_CHECK_EQUAL(cluster::labelled().size(), 3U);
            const auto r = heavy.finish();
            BOOST_TEST_MESSAGE("heavy load: " << json::serialize(r));
            BOOST_CHECK_EQUAL(r.at("failed").to_number<std::int64_t>(), 0);
            BOOST_CHECK_GT(r.at("ok").to_number<std::int64_t>(), 5000);
        }

        // 3. A light load below the low mark: one front end is drained
        //    through the group, then its container goes; never below two.
        {
            load_run light(4.0, 240, "down");
            std::set<std::string> drained;
            const bool shrunk = wait_for(
                [&] {
                    seen = members();
                    if (seen) {
                        for (const auto& m : front_ends(*seen)) {
                            if (m._drain != 0) {
                                drained.insert(m._id);
                            }
                        }
                    }
                    return cluster::labelled().size() == 2;
                },
                230s);
            BOOST_REQUIRE_MESSAGE(
                shrunk, "no front end was removed: " << (seen ? describe(*seen)
                                                              : std::string("no answer")));
            // It was drained through the group before it went.
            BOOST_CHECK_EQUAL(drained.size(), 1U);
            const auto r = light.finish();
            BOOST_TEST_MESSAGE("light load: " << json::serialize(r));
            BOOST_CHECK_EQUAL(r.at("failed").to_number<std::int64_t>(), 0);
            BOOST_CHECK_EQUAL(cluster::labelled().size(), 2U);
        }
        passed = boost::unit_test::results_collector
                     .results(boost::unit_test::framework::current_test_case().p_id)
                     .passed();
    }

    // 4. The leak audit: nothing this run created is left.
    const auto left = os::real_exec({os::container_runtime(), "ps", "--all", "--quiet", "--filter",
                                     "label=kythira.cluster=" + cluster_name()});
    BOOST_CHECK_MESSAGE(left.out.empty(), "containers left behind: " << left.out);
}
