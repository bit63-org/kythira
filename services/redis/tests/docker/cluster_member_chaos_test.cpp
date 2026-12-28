// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE cluster_member_chaos_test
#include <boost/test/execution_monitor.hpp>
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <kythira/redis/resp_protocol.hpp>
#include <test_ports.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Kythira as a member of a real Redis Cluster, in containers
// (.kiro/specs/redis-migration-tooling/ task 15, Requirement 15.10), for
// every pinned Redis and Valkey version (design "Version coupling").
// services/redis/docker/cluster-member-compose.yml has a six-node Redis or
// Valkey cluster (three primaries, one replica each), three Kythira data
// nodes, three Kythira gateways (the nodes killed) and a cluster-client
// workload: redis-py RedisCluster and go-redis
// ClusterClient INCRing 2000 counters over every slot the whole time.
//
// Per version: KYTHIRA.CLUSTER JOIN; IMPORT the first primary's slots,
// killing the gateway that holds the member half way (another takes the
// member over and finishes); kill a Redis primary, whose replica must win
// an election in which the member votes; kill the member's gateway again
// while nothing moves (gossip only); IMPORT every other slot; EXPORT all of
// them back to the three primaries, killing the member's gateway during the
// first range; LEAVE. The workload then reads every counter back: none may
// have lost an acknowledged INCR, and outside the windows in which a
// container is down no client may have seen an error at all (-ASK,
// -MOVED and -TRYAGAIN are the clients' to follow).
//
// KYTHIRA_CM_SERVERS (comma-separated names from k_servers) narrows the
// run; KYTHIRA_CM_REGISTRY replaces "docker.io/" in the image names.

using namespace std::chrono_literals;
namespace os = docker_chaos::os;

namespace {

/// The pinned versions (design.md "Version coupling"), by digest.
struct server {
    std::string _name;
    std::string _image;  // without the registry
};
const std::vector<server> k_servers{
    {"redis-7.2",
     "library/redis:7.2@sha256:de80d71eabbf2b826fc2d9fad8b6447082506bf18f4244e636dea5b52c128617"},
    {"redis-7.4",
     "library/redis:7.4@sha256:16dbff7a6f4845d2c1f0efefff624e5812cf076539fc3208ac4fa8d701e5c80c"},
    {"redis-8.0",
     "library/redis:8.0@sha256:ae471bdc20de180beed36e347d170ec0bdf8faa327959ea1f24692f22b05b955"},
    {"redis-8.2",
     "library/redis:8.2@sha256:1aae156b97bda62ea7adf0ad0fa1e01985040b190209f669b82408caa110a3b6"},
    {"redis-8.4",
     "library/redis:8.4@sha256:1a9eab349209e064c133339947c33b8cb6ff99283705ac28bd156297eb98fbd7"},
    {"valkey-7.2",
     "valkey/valkey:7.2@sha256:b410d4e4938e7a9ed4d977df6bf1e86c5398d88982ea6ca62e0dc6a184b0063f"},
    {"valkey-8.0",
     "valkey/valkey:8.0@sha256:c09bb4e75c4e5eef48b288b897055a0f93d8e3b693d1c85eb337f84243f612b2"},
    {"valkey-8.1",
     "valkey/valkey:8.1@sha256:d7fbb828d41b0d6859be1f33d53f65b5f7c3f07a4052e6b83b3b3664d2f147cd"},
    {"valkey-9.0",
     "valkey/valkey:9.0@sha256:576f01afef3e5fa0110d73dfc24b33369a16c74c16d5f31846c71fc345355d9d"},
};

constexpr int k_kythira = 3;
constexpr int k_redis = 6;
constexpr int k_slots = 16384;

std::string env_or(const char* name, const std::string& otherwise) {
    const char* v = std::getenv(name);
    return v != nullptr && *v != '\0' ? std::string(v) : otherwise;
}

std::string compose_file() {
    return env_or("KYTHIRA_CM_COMPOSE_FILE", "services/redis/docker/cluster-member-compose.yml");
}

std::vector<std::string> compose_cmd(std::initializer_list<std::string> args) {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file()});
    cmd.insert(cmd.end(), args);
    return cmd;
}

std::string rc(int i) {
    return "rc-" + std::to_string(i);
}
std::string kg(int i) {
    return "kg-" + std::to_string(i);
}

/// Index 0 is kd-1 (every layer), 1-3 are kg-1..kg-3 (the gateways).
std::array<std::uint16_t, k_kythira + 1> g_ports{};

bool await(const std::function<bool()>& pred, std::chrono::seconds limit) {
    const auto until = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < until) {
        try {
            if (pred()) {
                return true;
            }
        } catch (const std::exception&) {
        }
        std::this_thread::sleep_for(250ms);
    }
    return false;
}

// ── RESP to the Kythira gateways, as "ops" ──

class resp_client {
public:
    explicit resp_client(std::uint16_t p) : _fd(::socket(AF_INET, SOCK_STREAM, 0)) {
        if (_fd < 0) {
            throw std::runtime_error("socket failed");
        }
        timeval tv{.tv_sec = 30, .tv_usec = 0};
        ::setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        int one = 1;
        ::setsockopt(_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(p);
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (::connect(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
            ::close(_fd);
            _fd = -1;
            throw std::runtime_error("connect to 127.0.0.1:" + std::to_string(p) + " refused");
        }
        if (call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
            throw std::runtime_error("AUTH refused");
        }
    }
    ~resp_client() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }
    resp_client(const resp_client&) = delete;
    resp_client& operator=(const resp_client&) = delete;
    resp_client(resp_client&&) = delete;
    resp_client& operator=(resp_client&&) = delete;

    std::string call(const std::vector<std::string>& argv) {
        std::string out = "*" + std::to_string(argv.size()) + "\r\n";
        for (const auto& a : argv) {
            out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
        }
        for (std::size_t sent = 0; sent < out.size();) {
            auto n = ::send(_fd, out.data() + sent, out.size() - sent, MSG_NOSIGNAL);
            if (n <= 0) {
                throw std::runtime_error("send failed");
            }
            sent += static_cast<std::size_t>(n);
        }
        std::size_t len = 0;
        while ((len = kythira::resp_reply_length(_buffer)) == 0) {
            std::array<char, 65536> chunk{};
            auto n = ::recv(_fd, chunk.data(), chunk.size(), 0);
            if (n <= 0) {
                throw std::runtime_error("connection closed or timed out waiting for a reply");
            }
            _buffer.append(chunk.data(), static_cast<std::size_t>(n));
        }
        auto reply = _buffer.substr(0, len);
        _buffer.erase(0, len);
        return reply;
    }

private:
    int _fd{-1};
    std::string _buffer;
};

/// One call on Kythira node `i`, on a fresh connection.
std::string kythira_call(int i, const std::vector<std::string>& argv) {
    resp_client c(g_ports.at(static_cast<std::size_t>(i)));
    return c.call(argv);
}

/// A bulk or integer field of a KYTHIRA.CLUSTER MEMBERS reply (the first
/// match: the reply has one member).
std::string job_field(const std::string& reply, const std::string& name) {
    const auto key = "$" + std::to_string(name.size()) + "\r\n" + name + "\r\n";
    const auto at = reply.find(key);
    if (at == std::string::npos) {
        return {};
    }
    auto pos = at + key.size();
    if (reply[pos] == ':') {
        return reply.substr(pos + 1, reply.find("\r\n", pos) - pos - 1);
    }
    const auto eol = reply.find("\r\n", pos);
    const auto len = std::stoul(reply.substr(pos + 1, eol - pos - 1));
    return reply.substr(eol + 2, len);
}

// ── the Redis nodes, through redis-cli in their containers ──

std::string cli(int i, std::initializer_list<std::string> args) {
    std::vector<std::string> cmd =
        compose_cmd({"exec", "-T", rc(i), "redis-cli", "--no-auth-warning", "--user", "ops",
                     "--pass", "ops-secret"});
    cmd.insert(cmd.end(), args);
    return os::real_exec(cmd).out;
}

/// Each line of `CLUSTER NODES` as its fields.
std::vector<std::vector<std::string>> nodes_of(const std::string& text) {
    std::vector<std::vector<std::string>> out;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        std::istringstream fields(line);
        std::vector<std::string> f;
        for (std::string w; fields >> w;) {
            f.push_back(w);
        }
        if (f.size() >= 8) {
            out.push_back(std::move(f));
        }
    }
    return out;
}

/// The slots `id` owns in one node's `CLUSTER NODES`.
std::set<int> slots_of(const std::string& text, const std::string& id) {
    std::set<int> out;
    for (const auto& f : nodes_of(text)) {
        if (f[0] != id) {
            continue;
        }
        for (std::size_t i = 8; i < f.size(); ++i) {
            if (f[i].starts_with('[')) {
                continue;
            }
            const auto dash = f[i].find('-');
            const int a = std::stoi(f[i].substr(0, dash));
            const int b = dash == std::string::npos ? a : std::stoi(f[i].substr(dash + 1));
            for (int s = a; s <= b; ++s) {
                out.insert(s);
            }
        }
    }
    return out;
}

/// Every Redis node (but those in `skip`) has `id` owning (or, with
/// `owned` false, not owning) each slot in [from, to].
bool all_see(const std::string& id, int from, int to, bool owned, const std::set<int>& skip = {}) {
    for (int i = 1; i <= k_redis; ++i) {
        if (skip.contains(i)) {
            continue;
        }
        const auto mine = slots_of(cli(i, {"CLUSTER", "NODES"}), id);
        for (int s = from; s <= to; ++s) {
            if (mine.contains(s) != owned) {
                return false;
            }
        }
    }
    return true;
}

bool cluster_ok(const std::set<int>& skip = {}) {
    for (int i = 1; i <= k_redis; ++i) {
        if (!skip.contains(i) &&
            cli(i, {"CLUSTER", "INFO"}).find("cluster_state:ok") == std::string::npos) {
            return false;
        }
    }
    return true;
}

/// The Redis primary (by service index) that owns `slot`, and its id.
std::pair<int, std::string> primary_of(int slot, const std::set<int>& skip = {}) {
    for (int i = 1; i <= k_redis; ++i) {
        if (skip.contains(i)) {
            continue;
        }
        for (const auto& f : nodes_of(cli(i, {"CLUSTER", "NODES"}))) {
            if (f[2].find("myself") != std::string::npos &&
                f[2].find("master") != std::string::npos &&
                slots_of(cli(i, {"CLUSTER", "NODES"}), f[0]).contains(slot)) {
                return {i, f[0]};
            }
        }
    }
    return {0, {}};
}

// ── the workload container ──

void workload_file(const std::string& path, bool present) {
    os::try_exec(os::real_exec, present
                                    ? compose_cmd({"exec", "-T", "workload", "touch", path})
                                    : compose_cmd({"exec", "-T", "workload", "rm", "-f", path}));
}

std::string workload_logs() {
    return os::real_exec(compose_cmd({"logs", "--no-color", "workload"})).out;
}

/// What the writers printed, from the files they also write it to
/// (/tmp/py.log, /tmp/go.log, and /tmp/done.log once both have finished).
/// The verdict is read from here, not from the container log: under
/// rootless Podman that goes through journald, whose rate limit drops
/// lines while the Kythira nodes log fast. It lost every error line the
/// writers printed in a run whose redis-py writer then reported one
/// steady error, so nothing said what the error was.
std::string workload_report() {
    return os::real_exec(compose_cmd({"exec", "-T", "workload", "sh", "-c",
                                      "cat /tmp/py.log /tmp/go.log /tmp/done.log 2>/dev/null"}))
        .out;
}

/// Names the scenario step for the log and for the writers, which tag
/// each error they report with it, so an error outside a fault window
/// says which step it came in.
void step(const std::string& name) {
    BOOST_TEST_MESSAGE(name);
    os::try_exec(os::real_exec, compose_cmd({"exec", "-T", "workload", "sh", "-c",
                                             "printf '%s\\n' \"$1\" > /tmp/phase", "sh", name}));
}

/// A container down: the workload counts the errors it sees meanwhile
/// apart, since a client connected to a killed node does see them.
class fault_window {
public:
    fault_window() { workload_file("/tmp/fault", true); }
    ~fault_window() { workload_file("/tmp/fault", false); }
    fault_window(const fault_window&) = delete;
    fault_window& operator=(const fault_window&) = delete;
    fault_window(fault_window&&) = delete;
    fault_window& operator=(fault_window&&) = delete;
};

// ── the scenario ──

std::string node_logs() {
    return os::real_exec(compose_cmd({"logs", "--no-color", "--tail", "120"})).out;
}

/// What each gateway still up knows of the member's job: its catalog
/// copy (`KYTHIRA.CATALOG STATUS`), the members it lists, and its whole
/// log's member and migration lines (the tail in node_logs() is too short
/// to reach back to the kill). A gateway that cannot read the catalog
/// lists no member and claims none. kd-1 comes first: it holds a replica,
/// so its answers are the catalog's own, and a gateway listing another
/// record (with a large cache-age-ms) serves a stale copy. Run 52318590598
/// had both gateways up list the killed holder's record and catalog
/// version for five minutes while another gateway finished the export,
/// with nothing to say which side was wrong.
std::string gateway_report(const std::set<int>& down) {
    std::ostringstream out;
    out << "── kd-1 (catalog replica) ──\n";
    for (const auto& c : std::vector<std::vector<std::string>>{{"KYTHIRA.CATALOG", "STATUS"},
                                                               {"KYTHIRA.CLUSTER", "MEMBERS"}}) {
        try {
            out << kythira_call(0, c) << "\n";
        } catch (const std::exception& e) {
            out << c.front() << ": " << e.what() << "\n";
        }
    }
    for (int i = 1; i <= k_kythira; ++i) {
        if (down.contains(i)) {
            continue;
        }
        out << "── " << kg(i) << " ──\n";
        for (const auto& c : std::vector<std::vector<std::string>>{
                 {"KYTHIRA.CATALOG", "STATUS"}, {"KYTHIRA.CLUSTER", "MEMBERS"}}) {
            try {
                out << kythira_call(i, c) << "\n";
            } catch (const std::exception& e) {
                out << c.front() << ": " << e.what() << "\n";
            }
        }
        std::istringstream log(os::real_exec(compose_cmd({"logs", "--no-color", kg(i)})).out);
        for (std::string l; std::getline(log, l);) {
            if ((l.find("redis migration") != std::string::npos ||
                 l.find("redis cluster member: ") != std::string::npos) &&
                l.find("slots imported") == std::string::npos &&
                l.find("slots exported") == std::string::npos) {
                out << l << "\n";
            }
        }
    }
    return out.str();
}

/// The gateway (kg-1..kg-3: Kythira nodes 4-6) holding the member now
/// ("gateway-<node id>"), 0 if none.
int holder(const std::string& members) {
    const auto owner = job_field(members, "lease-owner");
    const auto dash = owner.rfind('-');
    const int node = dash == std::string::npos ? 0 : std::atoi(owner.c_str() + dash + 1);
    return node > k_kythira && node <= 2 * k_kythira ? node - k_kythira : 0;
}

std::string members_from_any(const std::set<int>& down = {}) {
    for (int i = 1; i <= k_kythira; ++i) {
        if (down.contains(i)) {
            continue;
        }
        try {
            return kythira_call(i, {"KYTHIRA.CLUSTER", "MEMBERS"});
        } catch (const std::exception&) {
        }
    }
    return {};
}

/// Every Redis node lists the member at the address its record gives (the
/// new holder's, once a takeover settles): clients that follow the
/// cluster's answers reach the holder.
bool member_address_settled() {
    const auto members = members_from_any();
    const auto id = job_field(members, "node-id");
    const auto address = job_field(members, "address");
    if (id.empty() || address.empty() || address.starts_with('?')) {
        return false;
    }
    const auto client = address.substr(0, address.find('@'));
    for (int i = 1; i <= k_redis; ++i) {
        bool seen = false;
        for (const auto& f : nodes_of(cli(i, {"CLUSTER", "NODES"}))) {
            if (f[0] == id) {
                seen = f[1].substr(0, f[1].find('@')) == client;
            }
        }
        if (!seen) {
            return false;
        }
    }
    return true;
}

/// A `done` for kill_holder_until: true once `moved()` (slots moved so far)
/// has grown by `by` since its first call. kill_holder_until first calls it
/// once another gateway holds the member, seconds after the kill, when every
/// slot the killed holder finished is already counted: what moves after
/// that is the new holder's work. The rest of the move is awaited apart: a
/// whole third in small steps takes the bit63 runners 5 to 10 minutes after
/// a takeover, with every step still moving (runs 52059317418,
/// 52192031207), and a limit on "takeover" cannot tell that from a stall.
std::function<bool()> moved_on(std::function<std::size_t()> moved, std::size_t by) {
    return [moved = std::move(moved), by, from = std::optional<std::size_t>{}]() mutable {
        const auto now = moved();
        if (!from) {
            from = now;
        }
        return now >= *from + by;
    };
}

/// Kill the gateway holding the member, wait for `done` (another gateway
/// carries on), then start it again.
void kill_holder_until(const std::string& why, const std::function<bool()>& done,
                       std::chrono::seconds limit) {
    const auto h = holder(members_from_any());
    BOOST_REQUIRE_MESSAGE(h >= 1 && h <= k_kythira, why << ": no holder in " << members_from_any());
    step(why + ": killing " + kg(h));
    {
        const fault_window fault;
        os::checked_exec(os::real_exec, compose_cmd({"kill", kg(h)}));
        BOOST_REQUIRE_MESSAGE(await(
                                  [&] {
                                      const auto other = holder(members_from_any({h}));
                                      return other != 0 && other != h && done();
                                  },
                                  limit),
                              why << ": no takeover\n"
                                  << members_from_any({h}) << "\n"
                                  << gateway_report({h}) << node_logs());
        os::checked_exec(os::real_exec, compose_cmd({"start", kg(h)}));
        BOOST_REQUIRE_MESSAGE(await([&] { return kythira_call(h, {"PING"}) == "+PONG\r\n"; }, 120s),
                              why << ": " << kg(h) << " did not come back");
        // Clients that held connections to the old address follow gossip:
        // the window stays open until every node sends them to the new
        // holder, and a client's next slot refresh after that.
        BOOST_REQUIRE(await([] { return cluster_ok(); }, 60s));
        BOOST_REQUIRE_MESSAGE(await(member_address_settled, 60s),
                              why << ": the cluster still lists another address\n"
                                  << members_from_any() << "\n"
                                  << cli(1, {"CLUSTER", "NODES"}));
        std::this_thread::sleep_for(3s);
    }
    step(why + ": " + kg(h) + " back");
}

/// Recreates gateway `g` (kg-1..kg-3) as `roles`, with `front_ends` for a
/// gateway alone.
void recreate_gateway(int g, const std::string& roles, const std::string& front_ends) {
    const auto prefix = "KG" + std::to_string(g) + "_";
    ::setenv((prefix + "ROLES").c_str(), roles.c_str(), 1);
    ::setenv((prefix + "FRONT_ENDS").c_str(), front_ends.c_str(), 1);
    os::checked_exec(os::real_exec,
                     compose_cmd({"up", "-d", "--force-recreate", "--no-deps", kg(g)}));
    BOOST_REQUIRE_MESSAGE(await([&] { return kythira_call(g, {"PING"}) == "+PONG\r\n"; }, 120s),
                          kg(g) << " (" << roles << ") does not answer\n"
                                << node_logs());
}

/// Splits the holding gateway into a gateway alone, over the other two
/// gateways' front ends, until another front end holds the member and the
/// cluster lists its address; then merges it back.
void split_and_merge_holder() {
    const auto h = holder(members_from_any());
    BOOST_REQUIRE_MESSAGE(h >= 1 && h <= k_kythira, "split: no holder in " << members_from_any());
    std::string front_ends;
    for (int g = 1; g <= k_kythira; ++g) {
        if (g != h) {
            front_ends += (front_ends.empty() ? "" : ",") + kg(g) + ":6379";
        }
    }
    step("split: " + kg(h) + " becomes a gateway over " + front_ends);
    const fault_window fault;
    recreate_gateway(h, "gateway", front_ends);
    BOOST_REQUIRE_MESSAGE(await(
                              [&] {
                                  const auto other = holder(members_from_any({h}));
                                  return other != 0 && other != h &&
                                         all_see(job_field(members_from_any(), "node-id"), 0,
                                                 k_slots - 1, true);
                              },
                              120s),
                          "split: no other front end took the member\n"
                              << members_from_any() << "\n"
                              << node_logs());
    BOOST_REQUIRE(await([] { return cluster_ok(); }, 60s));
    BOOST_REQUIRE_MESSAGE(await(member_address_settled, 60s),
                          "split: the cluster still lists another address\n"
                              << members_from_any());
    // The split gateway sends cluster clients on to the holder.
    const auto moved = kythira_call(h, {"SET", "{split}", "1"});
    BOOST_TEST((moved.starts_with("-MOVED ") || moved.starts_with("-TRYAGAIN")), moved);
    std::this_thread::sleep_for(3s);
    step("merge: " + kg(h) + " takes its front end back");
    recreate_gateway(h, "gateway,front_end", "");
    BOOST_REQUIRE(await([] { return cluster_ok(); }, 60s));
    BOOST_REQUIRE(await(member_address_settled, 60s));
    std::this_thread::sleep_for(3s);
}

/// A failed version's whole logs, one file per container, under
/// `$KYTHIRA_CM_OUT/<version>/` (CI uploads that directory): the job log
/// only keeps node_logs()'s last lines, which seldom reach back to the
/// step that went wrong.
void save_logs(const std::string& version) {
    const auto out = env_or("KYTHIRA_CM_OUT", "");
    if (out.empty()) {
        return;
    }
    const auto dir = std::filesystem::path(out) / version;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::vector<std::string> services{"kd-1", "kd-2", "kd-3", "workload"};
    for (int i = 1; i <= k_kythira; ++i) {
        services.push_back(kg(i));
    }
    for (int i = 1; i <= k_redis; ++i) {
        services.push_back(rc(i));
    }
    for (const auto& name : services) {
        std::ofstream(dir / (name + ".log"))
            << os::real_exec(compose_cmd({"logs", "--no-color", "--timestamps", name})).out;
    }
    std::ofstream(dir / "workload-report.txt") << workload_report();
    std::cerr << "logs saved to " << dir.string() << "\n";
}

void run_version(const server& srv) {
    const auto registry = env_or("KYTHIRA_CM_REGISTRY", "docker.io/");
    ::setenv("KYTHIRA_CM_SERVER_IMAGE", (registry + srv._image).c_str(), 1);
    os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
    struct down {
        explicit down(std::string name) : _name(std::move(name)) {}
        std::string _name;
        down(const down&) = delete;
        down& operator=(const down&) = delete;
        down(down&&) = delete;
        down& operator=(down&&) = delete;
        ~down() {
            if (std::uncaught_exceptions() > 0 ||
                !boost::unit_test::results_collector_t::instance()
                     .results(boost::unit_test::framework::current_test_case().p_id)
                     .passed()) {
                std::cerr << "── logs ──\n"
                          << node_logs() << "\n── workload ──\n"
                          << workload_logs() << "\n── workload report ──\n"
                          << workload_report();
                save_logs(_name);
            }
            if (env_or("KYTHIRA_CM_KEEP", "").empty()) {  // set to look at a failed stack
                os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
            }
        }
    } const cleanup(srv._name);
    os::checked_exec(os::real_exec,
                     compose_cmd({"up", "-d", rc(1), rc(2), rc(3), rc(4), rc(5), rc(6), "kd-1",
                                  "kd-2", "kd-3", kg(1), kg(2), kg(3)}));

    // The Redis cluster: three primaries, a replica each.
    BOOST_REQUIRE_MESSAGE(await(
                              [] {
                                  for (int i = 1; i <= k_redis; ++i) {
                                      if (cli(i, {"PING"}).find("PONG") == std::string::npos) {
                                          return false;
                                      }
                                  }
                                  return true;
                              },
                              120s),
                          node_logs());
    // One IPv4 address per name: under rootless Podman, aardvark-dns can
    // answer `getent hosts` with more than one line (one per address), and
    // a second line without ":6379" breaks redis-cli's argument list.
    const std::string create =
        "redis-cli --cluster create "
        "$(for h in rc-1 rc-2 rc-3 rc-4 rc-5 rc-6; do "
        "echo \"$(getent ahostsv4 $h | head -n 1 | cut -d' ' -f1):6379\"; done) "
        "--cluster-replicas 1 --cluster-yes --no-auth-warning --user ops --pass ops-secret";
    os::checked_exec(os::real_exec, compose_cmd({"exec", "-T", rc(1), "sh", "-c", create}));
    BOOST_REQUIRE_MESSAGE(await([] { return cluster_ok(); }, 120s), cli(1, {"CLUSTER", "NODES"}));

    // Kythira, then the workload.
    BOOST_REQUIRE_MESSAGE(await(
                              [] {
                                  for (int i = 0; i <= k_kythira; ++i) {
                                      if (kythira_call(i, {"PING"}) != "+PONG\r\n") {
                                          return false;
                                      }
                                  }
                                  return true;
                              },
                              180s),
                          node_logs());
    BOOST_REQUIRE(await(
        [] {
            const auto r = kythira_call(0, {"KYTHIRA.FORMAT", "UPGRADE", "4"});
            return r == "+OK\r\n" || r.find("already") != std::string::npos;
        },
        60s));
    os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "--no-deps", "workload"}));
    BOOST_REQUIRE_MESSAGE(await(
                              [] {
                                  const auto l = workload_report();
                                  return l.find("py: writing") != std::string::npos &&
                                         l.find("go: writing") != std::string::npos;
                              },
                              120s),
                          workload_report() << "\n"
                                            << workload_logs());

    // JOIN.
    step(srv._name + ": join");

    std::string joined;
    BOOST_REQUIRE_MESSAGE(await(
                              [&] {
                                  joined = kythira_call(
                                      1, {"KYTHIRA.CLUSTER", "JOIN", "rc-1:6379", "USER", "ops",
                                          "PASSWORD-ENV", "KYTHIRA_MIGRATE_OPS"});
                                  return joined.starts_with("*1\r\n$40\r\n");
                              },
                              60s),
                          joined);
    const auto member = joined.substr(9, 40);
    BOOST_TEST_MESSAGE(srv._name << ": member " << member);
    BOOST_REQUIRE_MESSAGE(await(
                              [&] {
                                  for (int i = 1; i <= k_redis; ++i) {
                                      bool seen = false;
                                      for (const auto& f : nodes_of(cli(i, {"CLUSTER", "NODES"}))) {
                                          seen =
                                              seen || (f[0] == member && f.back() == "connected");
                                      }
                                      if (!seen) {
                                          return false;
                                      }
                                  }
                                  return true;
                              },
                              60s),
                          cli(1, {"CLUSTER", "NODES"}));

    // IMPORT the first primary's slots, killing the member's gateway half way.
    const auto [first, first_id] = primary_of(0);
    BOOST_REQUIRE(first != 0);
    const auto first_range = slots_of(cli(first, {"CLUSTER", "NODES"}), first_id);
    const int first_to = *first_range.rbegin();
    // One slot at a time (the default), so the kill lands mid-import.
    step("import 0-" + std::to_string(first_to));
    BOOST_REQUIRE(kythira_call(1, {"KYTHIRA.CLUSTER", "IMPORT", "0-" + std::to_string(first_to),
                                   "AUTH-USER", "ops", "AUTH-PASSWORD-ENV", "KYTHIRA_MIGRATE_OPS"})
                      .starts_with("$"));
    BOOST_REQUIRE_MESSAGE(
        await([&] { return slots_of(cli(first, {"CLUSTER", "NODES"}), member).size() >= 1000; },
              300s),
        members_from_any());
    kill_holder_until(
        "import 0-" + std::to_string(first_to),
        moved_on([&] { return slots_of(cli(first, {"CLUSTER", "NODES"}), member).size(); }, 32),
        300s);
    // The new holder carries on; the rest goes in bigger steps (the
    // running import takes the new STEP at its next renewal).
    std::string imported;
    BOOST_REQUIRE_MESSAGE(
        await(
            [&] {
                imported = kythira_call(
                    1, {"KYTHIRA.CLUSTER", "IMPORT", "0-" + std::to_string(first_to), "AUTH-USER",
                        "ops", "AUTH-PASSWORD-ENV", "KYTHIRA_MIGRATE_OPS", "STEP", "256"});
                return imported.starts_with("$");
            },
            60s),
        imported);
    BOOST_REQUIRE_MESSAGE(await([&] { return all_see(member, 0, first_to, true); }, 600s),
                          "import 0-" << first_to << ": not finished after the takeover\n"
                                      << members_from_any() << "\n"
                                      << cli(first, {"CLUSTER", "NODES"}));
    BOOST_REQUIRE(await([] { return cluster_ok(); }, 60s));

    // A Redis primary fails; its replica is elected with the member voting.
    const auto [victim, victim_id] = primary_of(k_slots - 1);
    BOOST_REQUIRE(victim != 0);
    step(srv._name + ": killing primary " + rc(victim));
    {
        const fault_window fault;
        os::checked_exec(os::real_exec, compose_cmd({"kill", rc(victim)}));
        BOOST_REQUIRE_MESSAGE(await(
                                  [&] {
                                      const auto [now, id] = primary_of(k_slots - 1, {victim});
                                      return now != 0 && id != victim_id && cluster_ok({victim});
                                  },
                                  120s),
                              cli(first, {"CLUSTER", "NODES"}));
        const auto voted = job_field(members_from_any(), "last-vote-epoch");
        BOOST_TEST((!voted.empty() && voted != "0"), "the member's last vote epoch: " << voted);
        os::checked_exec(os::real_exec, compose_cmd({"start", rc(victim)}));
        BOOST_REQUIRE(await([] { return cluster_ok(); }, 120s));
        std::this_thread::sleep_for(3s);
    }
    step(srv._name + ": " + rc(victim) + " back");

    // The member's gateway dies while nothing moves: gossip alone.
    kill_holder_until(
        "gossip", [&] { return all_see(member, 0, first_to, true) && cluster_ok(); }, 120s);

    // Every other slot.
    step("import " + std::to_string(first_to + 1) + "-16383");
    const auto started = std::chrono::steady_clock::now();
    BOOST_REQUIRE(kythira_call(1, {"KYTHIRA.CLUSTER", "IMPORT",
                                   std::to_string(first_to + 1) + "-16383", "STEP", "256",
                                   "AUTH-USER", "ops", "AUTH-PASSWORD-ENV", "KYTHIRA_MIGRATE_OPS"})
                      .starts_with("$"));
    BOOST_REQUIRE_MESSAGE(await([&] { return all_see(member, 0, k_slots - 1, true); }, 600s),
                          members_from_any() << "\n"
                                             << cli(1, {"CLUSTER", "NODES"}));
    BOOST_TEST_MESSAGE(srv._name << ": the rest imported in "
                                 << std::chrono::duration_cast<std::chrono::seconds>(
                                        std::chrono::steady_clock::now() - started)
                                        .count()
                                 << " s");
    BOOST_REQUIRE(await([] { return cluster_ok(); }, 60s));
    std::vector<std::string> primaries;
    for (int i = 1; i <= k_redis; ++i) {
        BOOST_TEST(cli(i, {"DBSIZE"}).find('0') == 0, rc(i) << " still has keys");
        for (const auto& f : nodes_of(cli(i, {"CLUSTER", "NODES"}))) {
            if (f[2].find("myself") == std::string::npos) {
                continue;
            }
            // An emptied primary stays one, and no node replicates from the
            // member (which cannot feed it).
            BOOST_TEST(f[3] != member, rc(i) << " replicates from the member");
            if (f[2].find("master") != std::string::npos) {
                primaries.push_back(f[0]);
            }
        }
    }
    BOOST_REQUIRE_GE(primaries.size(), 3U);

    // A layer split and merge while the member owns every slot: the
    // gateway holding it drops its front end (the member moves to another
    // gateway's front end, and the split gateway sends cluster clients
    // there), then takes it back.
    split_and_merge_holder();
    step(srv._name + ": split and merged");

    // EXPORT everything back, a third to each primary; the member's
    // gateway dies during the first third.
    const std::array<std::pair<int, int>, 3> thirds{{{0, 5460}, {5461, 10922}, {10923, 16383}}};
    for (std::size_t t = 0; t < thirds.size(); ++t) {
        const auto [from, to] = thirds.at(t);
        const auto range = std::to_string(from) + "-" + std::to_string(to);
        step("export " + range);
        std::string exported;
        BOOST_REQUIRE_MESSAGE(await(
                                  [&] {
                                      // Small steps for the third with the
                                      // kill in it, so it lands mid-export.
                                      exported = kythira_call(
                                          1, {"KYTHIRA.CLUSTER", "EXPORT", range, "TO",
                                              primaries.at(t), "STEP", t == 0 ? "16" : "256"});
                                      return exported.starts_with("$");
                                  },
                                  60s),
                              exported);
        const auto back = [&] {
            return all_see(primaries.at(t), from, to, true) && all_see(member, from, to, false);
        };
        if (t == 0) {
            BOOST_REQUIRE(await(
                [&] {
                    return slots_of(cli(1, {"CLUSTER", "NODES"}), primaries.at(t)).size() >= 500;
                },
                300s));
            kill_holder_until(
                "export " + range,
                moved_on(
                    [&] { return slots_of(cli(1, {"CLUSTER", "NODES"}), primaries.at(t)).size(); },
                    32),
                300s);
            // The rest of the third in bigger steps, as for the import. On a
            // fast runner the new holder can finish the third while the
            // killed gateway restarts: the member then owns none of it,
            // and EXPORT says so (an import has no such answer: its
            // re-issue just leaves nothing to import).
            BOOST_REQUIRE_MESSAGE(
                await(
                    [&] {
                        exported = kythira_call(1, {"KYTHIRA.CLUSTER", "EXPORT", range, "TO",
                                                    primaries.at(t), "STEP", "256"});
                        return exported.starts_with("$") ||
                               (exported.find("no Kythira member owns any of the slots") !=
                                    std::string::npos &&
                                back());
                    },
                    60s),
                exported);
        }
        BOOST_REQUIRE_MESSAGE(await(back, 600s), members_from_any()
                                                     << "\n"
                                                     << cli(1, {"CLUSTER", "NODES"}));
        BOOST_REQUIRE(await([] { return job_field(members_from_any(), "export").empty(); }, 60s));
    }
    BOOST_REQUIRE(await([] { return cluster_ok(); }, 60s));

    // The workload's verdict.
    step("read-back");
    workload_file("/tmp/stop", true);
    BOOST_REQUIRE_MESSAGE(
        await([] { return workload_report().find("WORKLOAD DONE") != std::string::npos; }, 300s),
        workload_report() << "\n"
                          << workload_logs());
    const auto logs = workload_report();
    // Every error line the writers printed (the first of each kind, in and
    // out of fault windows), passed or not: an error type the clients only
    // see now and then still shows its text and step in a green run.
    {
        std::istringstream lines(logs);
        for (std::string l; std::getline(lines, l);) {
            if (l.size() > 13 && (l.starts_with("py: ") || l.starts_with("go: ")) && l[6] == ':' &&
                l[9] == ':') {
                BOOST_TEST_MESSAGE(srv._name << ": " << l);
            }
        }
    }
    for (const std::string who : {"py", "go"}) {
        const auto at = logs.find("RESULT " + who + " ");
        BOOST_REQUIRE_MESSAGE(at != std::string::npos, who << ": no RESULT\n" << logs);
        const auto line = logs.substr(at, logs.find('\n', at) - at);
        BOOST_TEST_MESSAGE(srv._name << ": " << line);
        // The writers' own lines name each error and the step it came in.
        BOOST_TEST(line.find(" lost=0 ") != std::string::npos, line << "\n" << logs);
        BOOST_TEST(line.find(" over=0 ") != std::string::npos, line << "\n" << logs);
        BOOST_TEST(line.find(" steady_errors=0 ") != std::string::npos, line << "\n" << logs);
        BOOST_TEST(line.find(" ops=0 ") == std::string::npos, line);
    }

    // Every slot went back to Redis: Kythira holds nothing (a write a
    // gateway served for a slot the member no longer owned would be left
    // here, invisible to the cluster).
    // The keys left name the slot and, with their values, how many writes
    // stayed behind.
    if (kythira_call(0, {"DBSIZE"}) != ":0\r\n") {
        // Each key left with its value: 1 is a key a write created again
        // here after it moved; the value Redis lacks is a key that never
        // moved.
        const auto scan = kythira_call(0, {"SCAN", "0", "COUNT", "1000"});
        std::ostringstream left;
        std::istringstream lines(scan);
        std::vector<std::string> names;
        for (std::string l; std::getline(lines, l);) {
            if (!l.empty() && l.back() == '\r') {
                l.pop_back();
            }
            names.push_back(l);
        }
        // The cursor's bulk string comes first, then the names'.
        for (std::size_t i = 4; i + 1 < names.size(); i += 2) {
            const auto& key = names[i + 1];
            left << key << " = " << kythira_call(0, {"GET", key});
        }
        BOOST_ERROR("left in Kythira (DBSIZE " << kythira_call(0, {"DBSIZE"}) << "):\n"
                                               << left.str() << scan);
    }

    // LEAVE: every node forgets the member. A LEAVE whose forget round
    // fails has already stopped the member; asking again finishes it.
    std::string left;
    std::string replies;
    BOOST_REQUIRE_MESSAGE(await(
                              [&] {
                                  left = kythira_call(1, {"KYTHIRA.CLUSTER", "LEAVE"});
                                  replies += left.empty() ? "(no reply)\n" : left;
                                  return left.starts_with(":");
                              },
                              60s),
                          replies);
    BOOST_TEST(await(
        [&] {
            for (int i = 1; i <= k_redis; ++i) {
                if (cli(i, {"CLUSTER", "NODES"}).find(member) != std::string::npos) {
                    return false;
                }
            }
            return true;
        },
        60s));
}

}  // namespace

// No Boost.Test timeout: it counts microseconds in 32 bits, so anything
// past 4294 s wraps (9 x 1500 s armed a 616 s alarm and cut the second
// version short). Every wait has its own limit and the CI job its own.
BOOST_AUTO_TEST_CASE(membership_on_every_pinned_version) {
    for (int i = 0; i <= k_kythira; ++i) {
        g_ports.at(static_cast<std::size_t>(i)) = kythira::testing::free_port();
        ::setenv(("KYTHIRA_CM_PORT_" + std::to_string(i)).c_str(),
                 std::to_string(g_ports.at(static_cast<std::size_t>(i))).c_str(), 1);
    }
    std::set<std::string> only;
    {
        std::istringstream names(env_or("KYTHIRA_CM_SERVERS", ""));
        for (std::string n; std::getline(names, n, ',');) {
            if (!n.empty()) {
                only.insert(n);
            }
        }
    }
    for (const auto& srv : k_servers) {
        if (!only.empty() && !only.contains(srv._name)) {
            continue;
        }
        BOOST_TEST_CONTEXT(srv._name) {
            BOOST_TEST_MESSAGE("── " << srv._name << " ──");
            const auto began = std::chrono::steady_clock::now();
            try {
                run_version(srv);
            } catch (const boost::execution_aborted&) {
                // A failed BOOST_REQUIRE: on to the next version.
            }
            BOOST_TEST_MESSAGE(srv._name << ": "
                                         << std::chrono::duration_cast<std::chrono::seconds>(
                                                std::chrono::steady_clock::now() - began)
                                                .count()
                                         << " s");
        }
    }
}
