// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// **Feature: ca-cluster-rpc-mtls**
// Multi-node ca_cluster_node coverage for the RPC-internal mTLS feature:
// brings up real ca_cluster_node subprocesses started with ONLY a static
// bootstrap credential (no CA-issued certificate exists yet — none can,
// since the CA root itself doesn't exist before this traffic creates it),
// wired into a real 3-node Raft cluster over loopback TCP+TLS, and
// confirms election/replication succeeds, bootstrap_ca commits, every node
// reaches rpc_tls_ready, cutover finalizes on all three (each records it
// under its data dir, followers included), and — the property
// this whole spec exists to prove — the cluster keeps operating normally
// (a certificate issuance still commits) after the bootstrap credential
// file is deleted on disk post-cutover.
//
// Also covers Property 3 (staggered finalization can never strand a peer):
// the third node is deliberately started well after the other two so its
// own rpc_tls_ready commit lags behind, and the test confirms connectivity
// (a successful issuance) holds throughout that staggered window, not just
// at the end.

#define BOOST_TEST_MODULE ca_cluster_node_rpc_tls_test

#include "test_ports.hpp"
#include <boost/test/unit_test.hpp>

#include <raft/bootstrap_identity.hpp>
#include <raft/ca_bootstrap_client.hpp>
#include <raft/certificate_authority.hpp>
#include <raft/certificate_provider.hpp>

#include "ca_cluster_node_process_wait.hpp"

#include <httplib.h>
#include <boost/json.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifndef CA_CLUSTER_NODE_PATH
#define CA_CLUSTER_NODE_PATH "ca_cluster_node"
#endif

using namespace raft::testing;

namespace {

auto find_free_port() -> int {
    // Below the ephemeral range and claimed for this process; a port
    // from bind(0) is ephemeral and unclaimed, so another test (or an
    // outgoing connection) can take it before the server binds.
    return static_cast<int>(kythira::testing::free_port());
}

// One ca_cluster_node subprocess, started with --rpc-tls-cert/--rpc-tls-key
// pointing at the shared bootstrap credential. RAII: SIGTERM + waitpid on
// destruction, matching tests/ca_cluster_node_test.cpp's own fixture.
struct rpc_tls_node_process {
    pid_t pid{-1};
    std::uint64_t node_id;
    int http_port;
    int rpc_port;
    std::string data_dir;
    std::string unseal_key_file;
    std::string auth_token;
    std::string peers_arg;
    std::string bootstrap_cert_path;
    std::string bootstrap_key_path;
    bool bootstrap;
    bool with_bootstrap_cred;             // false simulates "operator omitted the flags"
    std::vector<std::string> extra_args;  // appended to every spawn

    rpc_tls_node_process(std::uint64_t id, int rpc_port_, int http_port_, std::string data_dir_,
                         std::string unseal_key_file_, std::string auth_token_,
                         std::string peers_arg_, std::string bootstrap_cert_path_,
                         std::string bootstrap_key_path_, bool bootstrap_,
                         bool with_bootstrap_cred_ = true,
                         std::vector<std::string> extra_args_ = {})
        : node_id(id),
          http_port(http_port_),
          rpc_port(rpc_port_),
          data_dir(std::move(data_dir_)),
          unseal_key_file(std::move(unseal_key_file_)),
          auth_token(std::move(auth_token_)),
          peers_arg(std::move(peers_arg_)),
          bootstrap_cert_path(std::move(bootstrap_cert_path_)),
          bootstrap_key_path(std::move(bootstrap_key_path_)),
          bootstrap(bootstrap_),
          with_bootstrap_cred(with_bootstrap_cred_),
          extra_args(std::move(extra_args_)) {
        std::filesystem::create_directories(data_dir);
        spawn();
    }

    ~rpc_tls_node_process() { stop(); }

    rpc_tls_node_process(const rpc_tls_node_process&) = delete;
    auto operator=(const rpc_tls_node_process&) -> rpc_tls_node_process& = delete;

    auto spawn() -> void {
        std::vector<std::string> argv_strs = {
            CA_CLUSTER_NODE_PATH,
            "--node-id",
            std::to_string(node_id),
            "--rpc-port",
            std::to_string(rpc_port),
            "--http-port",
            std::to_string(http_port),
            "--data-dir",
            data_dir,
            "--unseal-key-file",
            unseal_key_file,
            "--auth-token",
            auth_token,
            // Every RPC call under RPC TLS pays a full TLS handshake
            // (asymmetric crypto, no session reuse across the per-call-
            // connect model — see tls_tcp_rpc.hpp's design comment), on top
            // of whatever plain TCP already costs. The plain-TCP
            // ca_cluster_node_test.cpp's default 150-300ms election
            // timeout / 50ms heartbeat interval leaves no headroom for that
            // under real host contention (shared CI runners, this
            // repository's own dev machines running several other things
            // at once) — generous, TLS-appropriate values here, not a test
            // workaround for a logic bug.
            // Every RPC call under RPC TLS pays a full TLS handshake
            // (asymmetric crypto, no session reuse across the per-call-
            // connect transport model — see tls_tcp_rpc.hpp's design
            // comment) on top of a new OS thread per connection on both
            // ends. Confirmed during this spec's implementation: even
            // 600/1200/200/2000ms (election-min/max/heartbeat/rpc) was
            // insufficient to avoid cascading re-elections under this
            // repository's own shared-host CI/dev contention once a
            // second concurrent RPC-heavy operation (record_rpc_tls_ready's
            // submit_command) overlaps with routine heartbeat traffic.
            // These much larger values trade test wall-clock time (still
            // comfortably inside this file's TIMEOUT) for headroom that
            // holds regardless of host load — this test asserts eventual
            // functional convergence, not latency.
            // No client-API TLS listener here, so keep that API on
            // loopback, the one plaintext case allowed without
            // --allow-plaintext-http.
            "--http-address",
            "127.0.0.1",
            "--election-timeout-min-ms",
            "3000",
            "--election-timeout-max-ms",
            "5000",
            "--heartbeat-interval-ms",
            "500",
            "--rpc-timeout-ms",
            "5000",
        };
        if (!peers_arg.empty()) {
            argv_strs.emplace_back("--peers");
            argv_strs.push_back(peers_arg);
        }
        if (bootstrap) {
            argv_strs.emplace_back("--bootstrap-ca");
        }
        if (with_bootstrap_cred) {
            argv_strs.emplace_back("--rpc-tls-cert");
            argv_strs.push_back(bootstrap_cert_path);
            argv_strs.emplace_back("--rpc-tls-key");
            argv_strs.push_back(bootstrap_key_path);
        }
        argv_strs.insert(argv_strs.end(), extra_args.begin(), extra_args.end());

        std::vector<char*> argv;
        argv.reserve(argv_strs.size() + 1);
        for (auto& s : argv_strs) {
            argv.push_back(s.data());
        }
        argv.push_back(nullptr);

        // fork()+prctl(PR_SET_PDEATHSIG)+execve() rather than posix_spawn:
        // if this test process dies abnormally before this object's
        // destructor runs, an orphaned ca_cluster_node child inherits this
        // process's stdout/stderr pipe and keeps it open indefinitely -
        // observed (in ca_cluster_node_test.cpp, which shares this exact
        // spawn pattern) to wedge ctest's own output capture. PR_SET_PDEATHSIG
        // makes the kernel SIGKILL this child directly the moment its
        // parent dies, for any reason, without relying on that parent's
        // own cleanup code running at all.
        pid_t parent_pid = getpid();
        pid = fork();
        BOOST_REQUIRE_MESSAGE(pid >= 0, "fork() failed: " << std::strerror(errno));
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() != parent_pid) {
                _exit(1);
            }
            execve(CA_CLUSTER_NODE_PATH, argv.data(), environ);
            _exit(127);  // execve() only returns on failure
        }
    }

    auto stop() -> void {
        if (pid > 0) {
            ::kill(pid, SIGTERM);
            // Bounded, not a plain blocking waitpid(): see
            // ca_cluster_node_process_wait.hpp's own comment for why -- this
            // is a safety net against a regression of the exact shutdown-
            // ordering bug that used to hang this process indefinitely on
            // SIGTERM, not an expectation that 30s is ever actually needed.
            if (!wait_for_exit_or_kill(pid, std::chrono::seconds(30))) {
                BOOST_ERROR("cluster_node_process::stop(): node " << node_id << " (pid " << pid
                                                                  << ") did not exit within 30s "
                                                                     "of SIGTERM; force-killed");
            }
            pid = -1;
        }
    }

    [[nodiscard]] auto is_running() const -> bool { return pid > 0; }
};

auto wait_healthy(int http_port, std::chrono::seconds timeout) -> bool {
    httplib::Client c("127.0.0.1", http_port);
    c.set_connection_timeout(1, 0);
    c.set_read_timeout(10, 0);
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        auto res = c.Get("/healthz");
        if (res && res->status == 200) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return false;
}

struct leader_probe_result {
    std::size_t node_index;
};

auto find_leader(const std::vector<std::unique_ptr<rpc_tls_node_process>>& nodes,
                 const std::string& auth_token, std::chrono::seconds timeout)
    -> std::optional<leader_probe_result> {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        for (std::size_t i = 0; i < nodes.size(); ++i) {
            if (!nodes[i]->is_running()) {
                continue;
            }
            httplib::Client c("127.0.0.1", nodes[i]->http_port);
            c.set_connection_timeout(1, 0);
            c.set_read_timeout(10, 0);
            auto res =
                c.Get("/v1/root-ca", httplib::Headers{{"Authorization", "Bearer " + auth_token}});
            if (res && res->status == 200 && !res->body.empty()) {
                return leader_probe_result{i};
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }
    return std::nullopt;
}

auto post_with_retry_on_not_ready(httplib::Client& client, const std::string& path,
                                  const httplib::Headers& headers, const std::string& body,
                                  std::chrono::seconds timeout) -> httplib::Result {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    httplib::Result res;
    do {
        res = client.Post(path, headers, body, "application/json");
        if (res && res->status != 503 && res->status != 502) {
            return res;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    } while (std::chrono::steady_clock::now() < deadline);
    return res;
}

// Issues one certificate against whichever node is currently leader,
// retrying find_leader() itself across the call in case of an in-flight
// failover — returns true iff an issuance ultimately succeeded (200).
auto try_issue_certificate(const std::vector<std::unique_ptr<rpc_tls_node_process>>& nodes,
                           const std::string& auth_token, std::chrono::seconds timeout) -> bool {
    auto leader = find_leader(nodes, auth_token, timeout);
    if (!leader.has_value()) {
        return false;
    }

    leaf_certificate_options opts;
    opts.subject.common_name = "rpc-tls-test-client";
    opts.dns_names = {"rpc-tls-test-client.example.com"};
    auto csr = generate_key_and_csr(opts);

    boost::json::object body;
    body["csr_pem"] = csr.csr_pem;
    body["dns_names"] = boost::json::array{boost::json::string("rpc-tls-test-client.example.com")};

    httplib::Client client("127.0.0.1", nodes[leader->node_index]->http_port);
    client.set_connection_timeout(5, 0);
    client.set_read_timeout(65, 0);
    auto res = post_with_retry_on_not_ready(client, "/v1/certificates",
                                            {{"Authorization", "Bearer " + auth_token}},
                                            boost::json::serialize(body), timeout);
    return res && res->status == 200;
}

constexpr const char* k_auth_token = "rpc-tls-test-token";

}  // namespace

BOOST_AUTO_TEST_CASE(bootstrap_cutover_and_survives_bootstrap_credential_deletion,
                     *boost::unit_test::timeout(550)) {
    auto tmp_root = (std::filesystem::temp_directory_path() /
                     ("ca_cluster_node_rpc_tls_test_" + std::to_string(::getpid())))
                        .string();
    std::filesystem::create_directories(tmp_root);
    std::string unseal_key_file = tmp_root + "/unseal.key";
    std::ofstream(unseal_key_file) << "rpc-tls-test-unseal-passphrase\n";

    // The shared, byte-identical bootstrap credential (Requirement 2.1).
    certificate_authority bootstrap_cred;
    std::string bootstrap_cert_path = tmp_root + "/bootstrap.crt";
    std::string bootstrap_key_path = tmp_root + "/bootstrap.key";
    std::ofstream(bootstrap_cert_path) << bootstrap_cred.root_certificate_pem();
    std::ofstream(bootstrap_key_path)
        << detail_testing::unsafe_extract_ca_private_key_pem(bootstrap_cred);

    struct info {
        std::uint64_t id;
        int rpc_port;
        int http_port;
    };
    std::vector<info> infos = {{1, find_free_port(), find_free_port()},
                               {2, find_free_port(), find_free_port()},
                               {3, find_free_port(), find_free_port()}};

    std::ostringstream peers;
    for (std::size_t i = 0; i < infos.size(); ++i) {
        if (i > 0) {
            peers << ",";
        }
        peers << infos[i].id << ":127.0.0.1:" << infos[i].rpc_port
              << "@http://127.0.0.1:" << infos[i].http_port;
    }
    std::string peers_arg = peers.str();

    std::vector<std::unique_ptr<rpc_tls_node_process>> nodes;
    // Property 3 (staggered finalization): nodes 1 and 2 start together,
    // node 3 starts noticeably later — by the time node 3 joins, 1 and 2
    // may already be mid-way through (or past) their own identity
    // acquisition. If Property 3 doesn't hold, node 3 joining late could
    // strand it or its earlier peers; the assertions below confirm
    // connectivity throughout, not just at the very end.
    for (std::size_t i = 0; i < 2; ++i) {
        nodes.push_back(std::make_unique<rpc_tls_node_process>(
            infos[i].id, infos[i].rpc_port, infos[i].http_port,
            tmp_root + "/node" + std::to_string(infos[i].id), unseal_key_file, k_auth_token,
            peers_arg, bootstrap_cert_path, bootstrap_key_path, /*bootstrap=*/i == 0));
    }
    BOOST_REQUIRE_MESSAGE(wait_healthy(nodes[0]->http_port, std::chrono::seconds(60)) &&
                              wait_healthy(nodes[1]->http_port, std::chrono::seconds(60)),
                          "first two nodes never became healthy");

    // Confirm the 2-node majority can already elect a leader, bootstrap the
    // CA root, and issue a certificate over RPC TLS, entirely before node 3
    // exists — proving the bootstrap credential alone is sufficient to
    // create the CA root that will eventually let node 3 cut over too.
    BOOST_REQUIRE_MESSAGE(try_issue_certificate(nodes, k_auth_token, std::chrono::seconds(60)),
                          "certificate issuance failed with only 2 of 3 nodes up");

    // Now bring up the third, late node.
    nodes.push_back(std::make_unique<rpc_tls_node_process>(
        infos[2].id, infos[2].rpc_port, infos[2].http_port,
        tmp_root + "/node" + std::to_string(infos[2].id), unseal_key_file, k_auth_token, peers_arg,
        bootstrap_cert_path, bootstrap_key_path, /*bootstrap=*/false));
    BOOST_REQUIRE_MESSAGE(wait_healthy(nodes[2]->http_port, std::chrono::seconds(60)),
                          "third (staggered) node never became healthy");

    // Connectivity must hold throughout the staggered window: issue several
    // certificates in a row while node 3 is presumably still acquiring its
    // own identity and cutover has not yet finalized clusterwide.
    for (int i = 0; i < 3; ++i) {
        BOOST_REQUIRE_MESSAGE(
            try_issue_certificate(nodes, k_auth_token, std::chrono::seconds(30)),
            "certificate issuance failed during staggered finalization window, attempt " << i);
    }

    // Give the cluster time to fully converge (all three rpc_tls_ready,
    // cutover finalized on all three) — no direct API for this, so poll via
    // repeated successful issuances over a window that comfortably exceeds
    // several 200ms maintenance ticks on all three nodes.
    bool converged = false;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (std::chrono::steady_clock::now() < deadline) {
        if (try_issue_certificate(nodes, k_auth_token, std::chrono::seconds(10))) {
            converged = true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    BOOST_REQUIRE_MESSAGE(converged, "cluster never reached a stable, issuance-capable state");

    // Every node, not only whichever one led when the last peer enrolled,
    // must finalize the cutover (drop the bootstrap credential from its RPC
    // trust policy) and record it, so a restart keeps it dropped. Followers
    // learn it from the leader's peer-authenticated trust state.
    auto all_finalized = [&] {
        for (const auto& info : infos) {
            if (!std::filesystem::exists(tmp_root + "/node" + std::to_string(info.id) +
                                         "/rpc_cutover_finalized")) {
                return false;
            }
        }
        return true;
    };
    auto finalize_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (!all_finalized() && std::chrono::steady_clock::now() < finalize_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    BOOST_REQUIRE_MESSAGE(all_finalized(), "not every node finalized the RPC TLS cutover");

    // The property this whole spec exists to prove: delete the bootstrap
    // credential files entirely, then confirm the cluster keeps operating
    // normally — every node's RPC transport must by now be relying solely
    // on CA-chain trust, not the (now-gone) bootstrap credential.
    std::filesystem::remove(bootstrap_cert_path);
    std::filesystem::remove(bootstrap_key_path);

    BOOST_REQUIRE_MESSAGE(
        try_issue_certificate(nodes, k_auth_token, std::chrono::seconds(60)),
        "certificate issuance failed after deleting the bootstrap credential post-cutover");

    for (auto& n : nodes) {
        n->stop();
    }
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
}

// Peer calls (trust-state fetch, enrollment) go over each peer's https://
// client API with the peer's certificate verified, chain and hostname,
// against the listener root in this node's own --tls-cert bundle. They
// used to run with verification off. Followers can only enroll and
// finalize the cutover through those verified calls, so every node
// recording the cutover proves they work end to end.
BOOST_AUTO_TEST_CASE(peers_enroll_and_cut_over_over_verified_https,
                     *boost::unit_test::timeout(550)) {
    auto tmp_root = (std::filesystem::temp_directory_path() /
                     ("ca_cluster_node_rpc_tls_https_test_" + std::to_string(::getpid())))
                        .string();
    std::filesystem::create_directories(tmp_root);
    std::string unseal_key_file = tmp_root + "/unseal.key";
    std::ofstream(unseal_key_file) << "rpc-tls-https-test-unseal-passphrase\n";

    certificate_authority bootstrap_cred;
    std::string bootstrap_cert_path = tmp_root + "/bootstrap.crt";
    std::string bootstrap_key_path = tmp_root + "/bootstrap.key";
    std::ofstream(bootstrap_cert_path) << bootstrap_cred.root_certificate_pem();
    std::ofstream(bootstrap_key_path)
        << detail_testing::unsafe_extract_ca_private_key_pem(bootstrap_cred);

    // The operator's listener CA: one root, a leaf per node naming the
    // address its peers dial.
    certificate_authority listener_ca;

    struct info {
        std::uint64_t id;
        int rpc_port;
        int http_port;
    };
    std::vector<info> infos = {{1, find_free_port(), find_free_port()},
                               {2, find_free_port(), find_free_port()},
                               {3, find_free_port(), find_free_port()}};

    std::ostringstream peers;
    for (std::size_t i = 0; i < infos.size(); ++i) {
        if (i > 0) {
            peers << ",";
        }
        peers << infos[i].id << ":127.0.0.1:" << infos[i].rpc_port
              << "@https://127.0.0.1:" << infos[i].http_port;
    }
    std::string peers_arg = peers.str();

    std::vector<std::unique_ptr<rpc_tls_node_process>> nodes;
    for (std::size_t i = 0; i < infos.size(); ++i) {
        leaf_certificate_options opts;
        opts.subject.common_name = "ca-node-" + std::to_string(infos[i].id);
        opts.ip_addresses = {"127.0.0.1"};
        opts.server_auth = true;
        opts.client_auth = false;
        auto leaf = listener_ca.issue(opts);
        auto dir = tmp_root + "/listener" + std::to_string(infos[i].id);
        std::filesystem::create_directories(dir);
        std::ofstream(dir + "/cert.pem") << leaf.chain_pem;
        std::ofstream(dir + "/key.pem") << leaf.private_key_pem;

        nodes.push_back(std::make_unique<rpc_tls_node_process>(
            infos[i].id, infos[i].rpc_port, infos[i].http_port,
            tmp_root + "/node" + std::to_string(infos[i].id), unseal_key_file, k_auth_token,
            peers_arg, bootstrap_cert_path, bootstrap_key_path, /*bootstrap=*/i == 0,
            /*with_bootstrap_cred=*/true,
            std::vector<std::string>{"--tls-cert", dir + "/cert.pem", "--tls-key",
                                     dir + "/key.pem"}));
    }
    // All three start at once. Nodes without --bootstrap-ca never campaign
    // while their log is empty, so node 1 still leads the first term and
    // creates the CA.

    auto all_have = [&](const std::string& file) {
        for (const auto& info : infos) {
            if (!std::filesystem::exists(tmp_root + "/node" + std::to_string(info.id) + "/" +
                                         file)) {
                return false;
            }
        }
        return true;
    };
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(240);
    while (!all_have("rpc_cutover_finalized") && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    BOOST_TEST(all_have("rpc_peer_cert.pem"), "not every node enrolled a peer identity");
    BOOST_TEST(all_have("rpc_cutover_finalized"),
               "not every node finalized the RPC TLS cutover over verified HTTPS");

    for (auto& n : nodes) {
        n->stop();
    }
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
}

// With --ca-hierarchy, Raft peer identities come from the bootstrap
// intermediate (az-cold-start Requirement 3.4): 400-day bootstrap identity
// certificates, presented with that intermediate since peers trust only the
// root. Every node must enroll one, cut over to it, and keep committing once
// the shared bootstrap credential is gone and the whole cluster restarts,
// which only works if peers verify each other through the intermediate.
BOOST_AUTO_TEST_CASE(peers_enroll_as_bootstrap_identities_with_ca_hierarchy,
                     *boost::unit_test::timeout(550)) {
    auto tmp_root = (std::filesystem::temp_directory_path() /
                     ("ca_cluster_node_rpc_tls_hierarchy_test_" + std::to_string(::getpid())))
                        .string();
    std::filesystem::create_directories(tmp_root);
    std::string unseal_key_file = tmp_root + "/unseal.key";
    std::ofstream(unseal_key_file) << "rpc-tls-hierarchy-test-unseal-passphrase\n";

    certificate_authority bootstrap_cred;
    std::string bootstrap_cert_path = tmp_root + "/bootstrap.crt";
    std::string bootstrap_key_path = tmp_root + "/bootstrap.key";
    std::ofstream(bootstrap_cert_path) << bootstrap_cred.root_certificate_pem();
    std::ofstream(bootstrap_key_path)
        << detail_testing::unsafe_extract_ca_private_key_pem(bootstrap_cred);

    struct info {
        std::uint64_t id;
        int rpc_port;
        int http_port;
    };
    std::vector<info> infos = {{1, find_free_port(), find_free_port()},
                               {2, find_free_port(), find_free_port()},
                               {3, find_free_port(), find_free_port()}};
    std::ostringstream peers;
    for (std::size_t i = 0; i < infos.size(); ++i) {
        if (i > 0) {
            peers << ",";
        }
        peers << infos[i].id << ":127.0.0.1:" << infos[i].rpc_port
              << "@http://127.0.0.1:" << infos[i].http_port;
    }
    const std::string peers_arg = peers.str();
    auto data_dir_of = [&](std::uint64_t id) { return tmp_root + "/node" + std::to_string(id); };

    std::vector<std::unique_ptr<rpc_tls_node_process>> nodes;
    for (std::size_t i = 0; i < infos.size(); ++i) {
        nodes.push_back(std::make_unique<rpc_tls_node_process>(
            infos[i].id, infos[i].rpc_port, infos[i].http_port, data_dir_of(infos[i].id),
            unseal_key_file, k_auth_token, peers_arg, bootstrap_cert_path, bootstrap_key_path,
            /*bootstrap=*/i == 0, /*with_bootstrap_cred=*/true,
            std::vector<std::string>{"--ca-hierarchy"}));
    }

    auto all_have = [&](const std::string& file) {
        return std::ranges::all_of(infos, [&](const info& i) {
            return std::filesystem::exists(data_dir_of(i.id) + "/" + file);
        });
    };
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(240);
    while (!all_have("rpc_cutover_finalized") && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    BOOST_REQUIRE_MESSAGE(all_have("rpc_cutover_finalized"),
                          "not every node finalized the RPC TLS cutover");

    for (const auto& i : infos) {
        std::ifstream in(data_dir_of(i.id) + "/rpc_peer_cert.pem");
        const std::string presented((std::istreambuf_iterator<char>(in)),
                                    std::istreambuf_iterator<char>());
        std::size_t count = 0;
        for (auto pos = presented.find("BEGIN CERTIFICATE"); pos != std::string::npos;
             pos = presented.find("BEGIN CERTIFICATE", pos + 1)) {
            ++count;
        }
        BOOST_TEST_INFO("node " << i.id);
        BOOST_TEST(count == 2U);  // the leaf and the bootstrap intermediate
        BOOST_TEST_INFO("node " << i.id);
        BOOST_TEST(bootstrap::is_bootstrap_identity(presented));
        const auto v = read_certificate_validity(presented);
        BOOST_TEST(
            std::chrono::duration_cast<std::chrono::days>(v.not_after - v.not_before).count() ==
            bootstrap::identity_validity.count());
    }

    // Drop the shared bootstrap credential and restart every node: the
    // cluster can only elect and commit through the intermediate chains.
    for (auto& n : nodes) {
        n->stop();
    }
    std::filesystem::remove(bootstrap_cert_path);
    std::filesystem::remove(bootstrap_key_path);
    nodes.clear();
    for (const auto& i : infos) {
        nodes.push_back(std::make_unique<rpc_tls_node_process>(
            i.id, i.rpc_port, i.http_port, data_dir_of(i.id), unseal_key_file, k_auth_token,
            peers_arg, bootstrap_cert_path, bootstrap_key_path, /*bootstrap=*/false,
            /*with_bootstrap_cred=*/false, std::vector<std::string>{"--ca-hierarchy"}));
    }
    BOOST_REQUIRE_MESSAGE(try_issue_certificate(nodes, k_auth_token, std::chrono::seconds(120)),
                          "no issuance after a restart on bootstrap identity peers alone");

    for (auto& n : nodes) {
        n->stop();
    }
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
}
