// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

// hsm_node processes on loopback, driven as hsm_test_cluster.hpp's
// cluster_driver (.kiro/specs/virtual-hsm/ task 11 and
// .kiro/specs/hsm-independent-layers/ tasks 1, 5 and 6). Each slot is one
// node: its id (slot index + 1), ports, certificate, data directory and
// KYTHIRA_HSM_ROLES ("" runs all three layers). The founding slots and
// any planned store slots form the address book; the founding slots are
// the groups' first voters. Slots added later run crypto only or endpoint
// only beside them; a planned slot joins the groups through a store move.
//
// What every node is told:
//
//   * KYTHIRA_HSM_API_URLS and KYTHIRA_HSM_PEER_IDENTITIES name the address
//     book (the nodes a crypto-only node reads through, and the members
//     forwarding and the share routes trust), less the node itself when it
//     runs no store;
//   * KYTHIRA_HSM_VOTERS, on a store node, is voters(): a node not in it
//     joins the groups as a learner (set_voters changes it for later
//     starts);
//   * KYTHIRA_NODE_PEERS is the address book's Raft addresses on a store
//     node and the node alone elsewhere (a crypto-only or endpoint node
//     joins no group);
//   * KYTHIRA_HSM_STORE_CLIENTS names every identity a crypto-only slot or
//     an in-process crypto layer may present (k_store_clients), so a store
//     member started before them already lets them in.

#include "hsm_test_cluster.hpp"
#include "hsm_test_pki.hpp"
#include "test_ports.hpp"

#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef HSM_NODE_PATH
#define HSM_NODE_PATH "hsm_node"
#endif

namespace kythira::hsm::test {

/// The first crypto-only slot's identity, which every store member lets
/// use its store API.
inline const std::string k_crypto_identity = "spiffe://test/crypto";
/// An in-process crypto layer's identity (a consumer's co-located crypto
/// node over the members' store API).
inline const std::string k_colocated_identity = "spiffe://test/colocated";
/// Every identity a store member accepts as a store client.
inline const std::vector<std::string> k_store_clients{
    k_crypto_identity, "spiffe://test/crypto-2", "spiffe://test/crypto-3", k_colocated_identity};

inline auto slurp(const std::filesystem::path& p) -> std::string {
    std::ifstream in(p);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

/// The hsm_node binary: $KYTHIRA_HSM_NODE_PATH when set (a run on a host
/// the test was not built on), else the path the build passed in.
inline auto hsm_node_path() -> std::string {
    const char* v = std::getenv("KYTHIRA_HSM_NODE_PATH");  // NOLINT(concurrency-mt-unsafe)
    return v != nullptr && *v != 0 ? std::string(v) : std::string(HSM_NODE_PATH);
}

/// Starts hsm_node with `env`, its output appended to `log`.
inline auto spawn_hsm_node(const std::vector<std::string>& env, const std::string& log) -> pid_t {
    std::string path = hsm_node_path();
    const pid_t pid = ::fork();
    BOOST_REQUIRE(pid >= 0);
    if (pid == 0) {
        const int fd = ::open(log.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        ::dup2(fd, 1);
        ::dup2(fd, 2);
        std::vector<char*> envp;
        envp.reserve(env.size() + 1);
        for (const auto& e : env) {
            envp.push_back(
                const_cast<char*>(e.c_str()));  // NOLINT(cppcoreguidelines-pro-type-const-cast)
        }
        envp.push_back(nullptr);
        std::array<char*, 2> argv{path.data(), nullptr};
        ::execve(argv[0], argv.data(), envp.data());
        ::_exit(127);
    }
    return pid;
}

/// The PKI, as a base so it exists before cluster_driver issues from it.
struct pki_holder {
    test_pki pki;
};

class process_cluster : private pki_holder, public cluster_driver {
public:
    struct slot {
        std::uint16_t raft = 0;
        std::uint16_t api = 0;
        std::uint16_t clients = 0;
        std::uint16_t metrics = 0;
        pid_t pid = -1;
        test_pki::files tls;
        std::string identity;
        /// KYTHIRA_HSM_ROLES; empty leaves it unset (all three).
        std::string roles;
        /// Added to the environment at every start (relay backends).
        std::vector<std::string> env;
        /// Where the current run's lines start in node.log (each start
        /// appends, so a restart is not ready on the last run's line).
        std::size_t log_mark = 0;
    };

    /// One founding slot per entry of `roles` (three when empty), all
    /// started, and `planned` store-only slots after them, in the address
    /// book but not started; then, unless `initialize_now` is false, the
    /// HSM is initialized through slot `via` (cluster_driver::initialize).
    explicit process_cluster(std::vector<std::string> roles = {}, std::size_t via = 0,
                             bool initialize_now = true, std::size_t planned = 0)
        : cluster_driver(pki) {
        std::random_device rd;
        _dir = std::filesystem::temp_directory_path() /
               ("kythira-hsm-cluster-" + std::to_string(rd()));
        std::filesystem::create_directories(_dir);
        if (roles.empty()) {
            roles.assign(3, std::string());
        }
        for (std::size_t i = 0; i < roles.size(); ++i) {
            (void)add_slot(roles[i], member_identity(i));
            _book.push_back(i);
            _voters.push_back(i);
        }
        for (std::size_t p = 0; p < planned; ++p) {
            _book.push_back(add_slot("store", member_identity(_slots.size())));
        }
        if (planned > 0) {
            // A migration cluster: the crypto member list is seeded from
            // the founding crypto members, never from the address book,
            // which names store-only nodes too.
            for (std::size_t i = 0; i < roles.size(); ++i) {
                if (crypto(i)) {
                    _crypto_book.push_back(i);
                }
            }
        }
        for (std::size_t i = 0; i < roles.size(); ++i) {
            start(i);
        }
        if (initialize_now) {
            initialize(std::chrono::seconds{120}, via);
        }
    }

    process_cluster(const process_cluster&) = delete;
    auto operator=(const process_cluster&) -> process_cluster& = delete;
    process_cluster(process_cluster&&) = delete;
    auto operator=(process_cluster&&) -> process_cluster& = delete;

    ~process_cluster() override {
        const auto id = boost::unit_test::framework::current_test_case().p_id;
        if (!boost::unit_test::results_collector.results(id).passed()) {
            dump_logs();
        }
        stop_all();
        if (std::getenv("KYTHIRA_HSM_CLUSTER_TEST_KEEP") == nullptr) {
            std::error_code ec;
            std::filesystem::remove_all(_dir, ec);
        }
    }

    [[nodiscard]] auto size() const -> std::size_t override { return _slots.size(); }

    [[nodiscard]] auto api_url(std::size_t i) const -> std::string override {
        return "https://localhost:" + std::to_string(_slots.at(i).api);
    }

    /// Slot i's client listener: an endpoint's is its relay.
    [[nodiscard]] auto client_at(std::size_t i) const -> endpoint override {
        return {"127.0.0.1", _slots.at(i).clients};
    }

    [[nodiscard]] auto crypto(std::size_t i) const -> bool override {
        return has_role(i, "crypto");
    }

    /// Whether slot i runs the store layer.
    [[nodiscard]] auto store(std::size_t i) const -> bool { return has_role(i, "store"); }

    [[nodiscard]] auto running(std::size_t i) const -> bool override {
        return _slots.at(i).pid > 0;
    }

    [[nodiscard]] auto at(std::size_t i) const -> const slot& { return _slots.at(i); }

    /// The slots whose nodes a store node starts its groups with as voters
    /// (the founding slots until set_voters).
    [[nodiscard]] auto store_set() const -> const std::vector<std::size_t>& { return _voters; }
    void set_voters(std::vector<std::size_t> voters) { _voters = std::move(voters); }

    /// The node ids of `slots`, as KYTHIRA_HSM_VOTERS and the store-move
    /// routes write them.
    [[nodiscard]] static auto ids_of(const std::vector<std::size_t>& slots)
        -> std::vector<std::string> {
        std::vector<std::string> out;
        for (const auto i : slots) {
            out.push_back(std::to_string(i + 1));
        }
        return out;
    }

    /// A new slot, not started: its own ports, certificate and directory.
    /// `identity` defaults to the slot's member identity.
    auto add_slot(const std::string& roles, std::string identity = {}) -> std::size_t {
        const auto i = _slots.size();
        slot s;
        const auto base = kythira::testing::free_port_block(4);
        s.raft = base;
        s.api = static_cast<std::uint16_t>(base + 1);
        s.clients = static_cast<std::uint16_t>(base + 2);
        s.metrics = static_cast<std::uint16_t>(base + 3);
        s.identity = identity.empty() ? member_identity(i) : std::move(identity);
        s.roles = roles;
        s.tls = pki.issue("node-" + std::to_string(i + 1),
                          "DNS:localhost,IP:127.0.0.1,URI:" + s.identity);
        _slots.push_back(std::move(s));
        return i;
    }

    /// KYTHIRA_HSM_ROLES for slot i from its next start.
    void set_roles(std::size_t i, std::string roles) { _slots.at(i).roles = std::move(roles); }

    void start(std::size_t i) override {
        auto& s = _slots.at(i);
        const auto dir = slot_dir(i);
        std::filesystem::create_directories(dir);
        const bool runs_store = store(i);
        const bool in_book = std::find(_book.begin(), _book.end(), i) != _book.end();
        std::string peers;
        std::string api_urls;
        std::string identities;
        for (const auto q : _book) {
            const auto& m = _slots[q];
            if (q == i && !runs_store) {
                continue;  // no member of the groups: not its own store member
            }
            const auto sep = std::string(api_urls.empty() ? "" : ",");
            peers += sep + std::to_string(q + 1) + "=127.0.0.1:" + std::to_string(m.raft);
            api_urls += sep + std::to_string(q + 1) + "=https://localhost:" + std::to_string(m.api);
            identities += sep + m.identity;
        }
        if (!runs_store || !in_book) {
            // Not a member of the groups: its node core lists only itself.
            peers = std::to_string(i + 1) + "=127.0.0.1:" + std::to_string(s.raft);
        }
        std::string voters;
        for (const auto& id : ids_of(_voters)) {
            voters += (voters.empty() ? "" : ",") + id;
        }
        std::string clients;
        for (const auto& c : k_store_clients) {
            clients += (clients.empty() ? "" : ",") + c;
        }
        std::vector<std::string> env{
            "KYTHIRA_NODE_ID=" + std::to_string(i + 1),
            "KYTHIRA_NODE_DATA_DIR=" + (dir / "data").string(),
            "KYTHIRA_NODE_PEERS=" + peers,
            "KYTHIRA_NODE_RAFT_BIND=127.0.0.1",
            "KYTHIRA_NODE_RAFT_PORT=" + std::to_string(s.raft),
            "KYTHIRA_NODE_TLS_CERT=" + s.tls.cert,
            "KYTHIRA_NODE_TLS_KEY=" + s.tls.key,
            "KYTHIRA_NODE_TLS_CA=" + pki.ca_path(),
            "KYTHIRA_NODE_METRICS_BIND=127.0.0.1",
            "KYTHIRA_NODE_METRICS_PORT=" + std::to_string(s.metrics),
            "KYTHIRA_HSM_API_LISTEN=127.0.0.1:" + std::to_string(s.api),
            "KYTHIRA_HSM_API_URLS=" + api_urls,
            "KYTHIRA_HSM_PEER_IDENTITIES=" + identities,
            std::string("KYTHIRA_HSM_OPERATORS=") + k_cluster_operator,
            "KYTHIRA_HSM_STORE_CLIENTS=" + clients,
            "KYTHIRA_HSM_CLIENT_LISTEN=127.0.0.1:" + std::to_string(s.clients),
            // CI runners cap RLIMIT_MEMLOCK; cheap PIN verifiers keep the
            // logins of many short sessions fast.
            "KYTHIRA_HSM_ALLOW_UNLOCKED_MEMORY=true",
            "KYTHIRA_HSM_PIN_COST_LOG2=10",
            "PATH=/usr/bin:/bin",
        };
        // Passed through so a node whose libraries were shipped beside it
        // (the CloudHSM interop instance, scripts/hsm-cloudhsm/) can load
        // them; that run failed with "libatomic.so.1: cannot open shared
        // object file" without it.
        if (const char* ld = std::getenv("LD_LIBRARY_PATH");  // NOLINT(concurrency-mt-unsafe)
            ld != nullptr && *ld != 0) {
            env.push_back(std::string("LD_LIBRARY_PATH=") + ld);
        }
        if (!s.roles.empty()) {
            env.push_back("KYTHIRA_HSM_ROLES=" + s.roles);
        }
        if (runs_store) {
            env.push_back("KYTHIRA_HSM_VOTERS=" + voters);
        }
        if (!_crypto_book.empty()) {
            std::string crypto_urls;
            for (const auto q : _crypto_book) {
                crypto_urls += (crypto_urls.empty() ? "" : ",") + _slots[q].identity +
                               "=https://localhost:" + std::to_string(_slots[q].api);
            }
            env.push_back("KYTHIRA_HSM_CRYPTO_URLS=" + crypto_urls);
        }
        env.insert(env.end(), s.env.begin(), s.env.end());
        s.log_mark = log(i).size();
        s.pid = spawn_hsm_node(env, (dir / "node.log").string());
    }

    /// A slot with KYTHIRA_HSM_ROLES=endpoint relaying to the client
    /// listeners of `backends`, each checked for being unsealed at its
    /// operator API, started; its index.
    auto start_endpoint(const std::vector<std::size_t>& backends) -> std::size_t {
        const auto i = prepare_endpoint(backends);
        start(i);
        return i;
    }

    /// start_endpoint's slot, not started (so a workload thread can run
    /// while it starts: no slot is added under it).
    auto prepare_endpoint(const std::vector<std::size_t>& backends) -> std::size_t {
        std::string relay;
        for (const auto b : backends) {
            relay += (relay.empty() ? "" : ",") + std::string("127.0.0.1:") +
                     std::to_string(_slots.at(b).clients) + "=" + api_url(b);
        }
        const auto i =
            add_slot("endpoint", "spiffe://test/endpoint-" + std::to_string(_slots.size() + 1));
        _slots[i].env = {"KYTHIRA_HSM_RELAY_BACKENDS=" + relay};
        _last_added = i;
        return i;
    }

    /// A slot with KYTHIRA_HSM_ROLES=crypto (no group member: its store is
    /// the members' store API), started; its index. The first one's
    /// identity is k_crypto_identity.
    auto start_crypto() -> std::size_t {
        const auto i = prepare_crypto();
        start(i);
        return i;
    }

    /// start_crypto's slot, not started.
    auto prepare_crypto() -> std::size_t {
        const auto n = ++_crypto_slots;
        BOOST_REQUIRE(n <= 3U);
        const auto i = add_slot(
            "crypto", n == 1 ? k_crypto_identity : k_crypto_identity + "-" + std::to_string(n));
        _last_added = i;
        return i;
    }

    /// Slot i's log so far.
    [[nodiscard]] auto log(std::size_t i) const -> std::string {
        return slurp(slot_dir(i) / "node.log");
    }

    /// The log of the slot start_endpoint or start_crypto added last.
    [[nodiscard]] auto extra_log() const -> std::string { return log(_last_added); }
    [[nodiscard]] auto endpoint_log() const -> std::string { return extra_log(); }

    /// Whether slot i's current run has logged that it is ready.
    [[nodiscard]] auto ready(std::size_t i) const -> bool {
        return log(i).find(" ready: ", _slots.at(i).log_mark) != std::string::npos;
    }

    void kill(std::size_t i) override {
        auto& s = _slots.at(i);
        if (s.pid <= 0) {
            return;
        }
        ::kill(s.pid, SIGKILL);
        int status = 0;
        ::waitpid(s.pid, &status, 0);
        s.pid = -1;
    }

    /// Stops slot i with SIGTERM, so what it wrote is flushed.
    void stop(std::size_t i) {
        auto& s = _slots.at(i);
        if (s.pid <= 0) {
            return;
        }
        ::kill(s.pid, SIGTERM);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
        int status = 0;
        while (std::chrono::steady_clock::now() < deadline) {
            if (::waitpid(s.pid, &status, WNOHANG) == s.pid) {
                s.pid = -1;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        BOOST_ERROR("an hsm_node ignored SIGTERM; killing it");
        ::kill(s.pid, SIGKILL);
        ::waitpid(s.pid, &status, 0);
        s.pid = -1;
    }

    void stop_all() {
        for (std::size_t i = 0; i < _slots.size(); ++i) {
            stop(i);
        }
    }

    /// Slot i's data directory (KYTHIRA_NODE_DATA_DIR).
    [[nodiscard]] auto data_dir(std::size_t i) const -> std::filesystem::path {
        return slot_dir(i) / "data";
    }

    /// Deletes slot i's data directory (it must be stopped): it starts
    /// again as a fresh replica.
    void wipe(std::size_t i) {
        BOOST_REQUIRE(!running(i));
        std::error_code ec;
        std::filesystem::remove_all(data_dir(i), ec);
    }

    /// Where slot i's files live: its data directory and its log.
    [[nodiscard]] auto slot_dir(std::size_t i) const -> std::filesystem::path {
        return _dir / ("node-" + std::to_string(i + 1));
    }

    /// The cluster's working directory.
    [[nodiscard]] auto dir() const -> const std::filesystem::path& { return _dir; }

    [[nodiscard]] auto ca_path() const -> std::string { return pki.ca_path(); }

    /// A certificate under `identity` from the cluster's CA (localhost
    /// names too, so it can also serve).
    [[nodiscard]] auto issue(const std::string& name, const std::string& identity)
        -> test_pki::files {
        return pki.issue(name, "DNS:localhost,IP:127.0.0.1,URI:" + identity);
    }

protected:
    [[nodiscard]] auto mutable_slot(std::size_t i) -> slot& { return _slots.at(i); }

private:
    [[nodiscard]] auto has_role(std::size_t i, std::string_view role) const -> bool {
        const auto& r = _slots.at(i).roles;
        return r.empty() || r.find(role) != std::string::npos;
    }

    /// To stderr, not BOOST_TEST_MESSAGE: CI runs the tests at Boost.Test's
    /// default log level, which drops messages, so a failed case on main
    /// left nothing to read but the failed check.
    void dump_logs() const {
        for (std::size_t i = 0; i < _slots.size(); ++i) {
            const auto text = log(i);
            const auto tail = text.size() > 6000 ? text.substr(text.size() - 6000) : text;
            std::cerr << "---- hsm_node " << i + 1 << " ("
                      << (_slots[i].roles.empty() ? "all roles" : _slots[i].roles)
                      << ") log tail ----\n"
                      << tail << '\n';
        }
    }

    std::filesystem::path _dir;
    std::vector<slot> _slots;
    /// Slots in KYTHIRA_HSM_API_URLS and the Raft address book.
    std::vector<std::size_t> _book;
    std::vector<std::size_t> _voters;
    /// Slots in KYTHIRA_HSM_CRYPTO_URLS (migration clusters only).
    std::vector<std::size_t> _crypto_book;
    std::size_t _last_added = 0;
    unsigned _crypto_slots = 0;
};

}  // namespace kythira::hsm::test
