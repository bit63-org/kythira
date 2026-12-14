// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ca_cluster_node — a Kythira Raft cluster member replicating a CA's root
// material, issuance ledger, and revocation list via `ca_state_machine`, and
// exposing the same client-facing HTTP API as `ca_service --serve`
// (/healthz, /v1/root-ca, /v1/certificates(+/renew), /v1/certificates/revoke,
// /v1/crl) on a port separate from the Raft-internal RPC port.
//
// Usage:
//   ca_cluster_node --node-id <n> --rpc-port <n> --http-port <n>
//                    --data-dir <path> --unseal-key-file <path>
//                    --peers <id>:<rpc_host>:<rpc_port>@<http_address>[,...]
//                    [--rpc-address <addr>] [--http-address <addr>] [--bootstrap-ca]
//                    [--ca-hierarchy]
//                    [--tls-cert <path> --tls-key <path>] [--peer-tls-ca <path>]
//                    [--rpc-tls-cert <path> --rpc-tls-key <path>]
//                    [--allow-plaintext-rpc] [--allow-plaintext-http]
//                    [--rpc-renewal-window-secs <n>]
//                    [--oidc-issuer-url <https url> [--oidc-alg RS256|ES256]
//                     [--oidc-key-rotation-days <n>] [--oidc-max-token-lifetime-secs <n>]
//                     [--oidc-audience <aud>]... [--oidc-workload-uri-prefix <uri>]]
//
// --oidc-issuer-url turns on the OIDC issuer (`.kiro/specs/iam-compatible-auth/`
// Requirement 1): the leader keeps a sealed signing key in the replicated
// state and rotates it, and /.well-known/openid-configuration and
// /.well-known/jwks.json are served without the bearer token.
// POST /v1/oidc/token then turns a Kythira-CA client certificate (mTLS, no
// bearer token) into a signed identity token for one of the --oidc-audience
// values: node certificates always qualify, workload certificates when their
// URI SAN is under --oidc-workload-uri-prefix.
//
// The client bearer token comes from $CA_SERVICE_AUTH_TOKEN (--auth-token
// still works, but leaves the token in /proc/<pid>/cmdline).
//
// --ca-key-uri pkcs11:token=...;object=...?module-path=...&pin-source=...
// keeps the CA's root key on a PKCS#11 token (`.kiro/specs/virtual-hsm/`
// task 13b): the virtual HSM through libkythira_pkcs11.so, a YubiHSM 2,
// CloudHSM or SoftHSM2. The bootstrapping node makes the root certificate
// by signing it with the token key, and the replicated state records
// "pkcs11:" and the key's URI (no library, no PIN) where it would hold the
// sealed key, so every leader signs on the token and a node started without
// --ca-key-uri refuses to lead instead of signing with nothing. Each node's
// URI may name its own library path and PIN source.
//
// --oidc-key-uri pkcs11:token=...?module-path=...&pin-source=... (task 13c)
// names the token the leader makes each OIDC signing key on (RS256: RSA
// 2048, ES256: P-256), labelled oidc-<random hex>; the state records the
// key's URI in place of the sealed key and tokens are signed on the token.
// Keys recorded before the flag was set stay sealed and sign as before.
// The unseal key is still required: it derives the peer enrollment key.
//
// Every node in the cluster SHALL be started with the SAME --unseal-key-file
// contents (Requirement 17.4) — losing it makes the persisted CA key
// unrecoverable. --bootstrap-ca SHALL be given to exactly one node, exactly
// once per cluster lifetime; every other node discovers the CA's root
// material via ordinary Raft log replication / snapshot installation.
//
// Non-leader nodes respond 308 (redirecting to the current leader's
// http_address, preserving method and body) or 503 ({"error":
// "no_known_leader"}) to every /v1/* request (Requirement 17.7).
//
// --rpc-tls-cert/--rpc-tls-key (`.kiro/specs/ca-cluster-rpc-mtls/`) enable
// mutual TLS on the Raft-internal RPC channel, bootstrapped by the given
// static, operator-provisioned credential (byte-identical across every
// node, same distribution channel as --unseal-key-file) and automatically
// cut over to the cluster's own CA root once it exists — see that spec's
// design.md for the full two-phase bootstrap. A node that has already
// completed that cutover in a prior run (a persisted peer certificate
// exists under --data-dir) rejoins using that identity directly — no
// bootstrap credential is needed at all after the first successful cutover.
//
// With neither the flags nor a persisted certificate, the RPC channel would
// be plain, unauthenticated TCP. The node refuses to start in that state
// unless --rpc-address is loopback (127.0.0.0/8, ::1, or a name such as
// "localhost" resolving only to those; single-host use) or the operator
// passes --allow-plaintext-rpc / CA_CLUSTER_ALLOW_PLAINTEXT_RPC=1.
//
// The client-facing HTTP API follows the same rule: without --tls-cert/
// --tls-key the node refuses to start unless --http-address is loopback or
// the operator passes --allow-plaintext-http / CA_CLUSTER_ALLOW_PLAINTEXT_HTTP=1.
// Calls to a peer's https:// address verify its certificate (chain and
// hostname) against --peer-tls-ca, or this node's own --tls-cert bundle, so
// every node's listener certificate must chain to one shared root and name
// the host its peers dial; an http:// peer address must be loopback unless
// plaintext HTTP is opted in.

#include "config.hpp"
#include "rpc_peer_files.hpp"
#include "run_ca_cluster_node.hpp"

#include <raft/ca_http_helpers.hpp>
#include <raft/process_init.hpp>
#include <raft/tls_tcp_rpc.hpp>

#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <utility>

namespace {

using ca_cluster_node::node_id_type;
using ca_cluster_node::read_unseal_key;
using ca_cluster_node::run_ca_cluster_node;

#ifdef KYTHIRA_HAS_OPENSSL
using ca_cluster_node::cluster_peer_node_ids;
using ca_cluster_node::have_valid_persisted_peer_cert;
using ca_cluster_node::read_whole_file;
using ca_cluster_node::rpc_cutover_marker_path;
using ca_cluster_node::rpc_peer_cert_path;
using ca_cluster_node::rpc_peer_key_path;
using ca_cluster_node::rpc_peer_root_path;
#endif

}  // namespace

int main(int argc, char** argv) {
    // With Folly linked this is folly::Init, which registers the Timekeeper
    // tcp_rpc_client's retry/backoff logic uses (without it, a failed RPC's
    // retry path aborts the process outright). It sees only the program
    // name, so gflags never meets this binary's own --node-id/--peers/etc.
    // flags, which ca_cluster_node parses itself, below.
    const kythira::process_init process_init(argv[0]);

    ca_cluster_node::ca_cluster_node_config cfg;
    try {
        cfg = ca_cluster_node::config_from_args(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "ca_cluster_node: " << e.what() << "\n";
        return 1;
    }

    if (cfg.print_root_fingerprint) {
        // Requirement 19.2: prints and exits without binding any port or
        // touching Raft/CA state.
        std::ifstream f(cfg.tls_cert_path, std::ios::binary);
        if (!f) {
            std::cerr << "ca_cluster_node: cannot open --tls-cert " << cfg.tls_cert_path << "\n";
            return 1;
        }
        std::string bundle((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        try {
            auto root = raft::testing::root_cert_from_pem_bundle(bundle);
            std::cout << "ca_cluster_node: root certificate SHA-256 fingerprint: "
                      << raft::testing::sha256_fingerprint_hex(root.get()) << "\n";
        } catch (const std::exception& ex) {
            std::cerr << "ca_cluster_node: failed to compute root fingerprint: " << ex.what()
                      << "\n";
            return 1;
        }
        return 0;
    }

    if (cfg.auth_token_from_argv) {
        std::cerr << "ca_cluster_node: WARNING: --auth-token puts the bearer token in the process "
                     "command line, readable by any local user via /proc or ps; set "
                     "$CA_SERVICE_AUTH_TOKEN instead\n";
    }

    // The bearer token and every issued certificate cross the client HTTP
    // API. Without TLS, refuse unless it is loopback-only or the operator
    // explicitly opted in (the same rule as plaintext Raft RPC below).
    if (cfg.tls_cert_path.empty() && !ca_cluster_node::plaintext_http_permitted(cfg)) {
        std::cerr << "ca_cluster_node: refusing to start: the client HTTP API would be plaintext "
                     "on "
                  << cfg.http_bind_address << ":" << cfg.http_port
                  << " (no --tls-cert/--tls-key given).\n"
                     "  Pass --tls-cert/--tls-key, bind --http-address to loopback for "
                     "single-host use, or pass --allow-plaintext-http (or set "
                     "CA_CLUSTER_ALLOW_PLAINTEXT_HTTP=1) to accept a plaintext API on a trusted "
                     "network.\n";
        return 1;
    }

    std::string unseal_passphrase;
    try {
        unseal_passphrase = read_unseal_key(cfg.unseal_key_file);
        cfg.peer_enrollment_key = raft::testing::derive_peer_enrollment_key(unseal_passphrase);
    } catch (const std::exception& e) {
        std::cerr << "ca_cluster_node: " << e.what() << "\n";
        return 1;
    }

#ifdef KYTHIRA_HAS_OPENSSL
    // Requirement 2.3 / 3.2 / 3.3: RPC TLS is "enabled" if the operator gave
    // --rpc-tls-cert/--rpc-tls-key OR this node already has a persisted peer
    // certificate from a prior cutover (Property 5 — the bootstrap
    // credential flags are not required on every subsequent restart).
    // Neither present: plain TCP, but only where plaintext_rpc_permitted()
    // allows it (see below). --rpc-tls-cert given but unreadable/invalid, with no
    // persisted fallback: fail closed (Requirement 2.3), surfaced naturally
    // by tls_tcp_rpc_server's constructor throwing, caught below.
    bool have_persisted = have_valid_persisted_peer_cert(cfg.data_dir);
    bool use_rpc_tls = !cfg.rpc_tls_cert_path.empty() || have_persisted;

    if (use_rpc_tls) {
        kythira::basic_tls_tcp_rpc_config<node_id_type> rpc_tls_config;
        if (have_persisted) {
            rpc_tls_config.cert_path = rpc_peer_cert_path(cfg.data_dir);
            rpc_tls_config.key_path = rpc_peer_key_path(cfg.data_dir);
            // Requirement 6.1: still dual-trust at startup unless this node
            // recorded the cutover (rpc_cutover_marker_path) before it went
            // down. Without that record it doesn't know whether every peer
            // had reached rpc_tls_ready, and maybe_refresh_rpc_trust_policy()
            // re-narrows within one maintenance tick once the leader reports
            // the full ready set. Using ca_root_only immediately would risk
            // rejecting a peer that itself hasn't cut over yet.
            auto root_pem = read_whole_file(rpc_peer_root_path(cfg.data_dir));
            kythira::basic_tls_rpc_trust_policy<node_id_type> policy;
            policy.ca_root_pem = root_pem;
            policy = policy.binding_peer_node_ids(cluster_peer_node_ids(cfg));
            // Once this node has seen the whole cluster cut over, a restart
            // trusts the root alone: re-admitting the bootstrap credential
            // here would let its holder speak as any node again.
            const bool cutover_done =
                std::filesystem::exists(rpc_cutover_marker_path(cfg.data_dir));
            if (!cfg.rpc_tls_cert_path.empty() && !cutover_done) {
                try {
                    auto bundle = read_whole_file(cfg.rpc_tls_cert_path);
                    if (bundle.has_value()) {
                        auto root = raft::testing::root_cert_from_pem_bundle(*bundle);
                        policy.bootstrap_fingerprint_hex =
                            raft::testing::ca_bootstrap_detail::sha256_fingerprint_hex_bare(
                                root.get());
                    }
                } catch (const std::exception&) {
                    // Bootstrap credential no longer needed (Property 5) —
                    // an unreadable/invalid one here is not fatal, just
                    // unused.
                }
            }
            rpc_tls_config.trust_policy = policy;
        } else {
            rpc_tls_config.cert_path = cfg.rpc_tls_cert_path;
            rpc_tls_config.key_path = cfg.rpc_tls_key_path;
            try {
                auto bundle = read_whole_file(cfg.rpc_tls_cert_path);
                if (!bundle.has_value()) {
                    std::cerr << "ca_cluster_node: cannot read --rpc-tls-cert "
                              << cfg.rpc_tls_cert_path << "\n";
                    return 1;
                }
                auto root = raft::testing::root_cert_from_pem_bundle(*bundle);
                rpc_tls_config.trust_policy = kythira::pinned_fingerprint<node_id_type>(
                    raft::testing::ca_bootstrap_detail::sha256_fingerprint_hex_bare(root.get()));
            } catch (const std::exception& ex) {
                std::cerr << "ca_cluster_node: failed to compute bootstrap credential fingerprint "
                             "from --rpc-tls-cert: "
                          << ex.what() << "\n";
                return 1;
            }
        }
        cfg.rpc_tls_config = rpc_tls_config;

        try {
            return run_ca_cluster_node<ca_cluster_node::ca_cluster_raft_types_tls>(
                std::move(cfg), std::move(unseal_passphrase));
        } catch (const std::exception& ex) {
            std::cerr << "ca_cluster_node: failed to start with RPC TLS enabled: " << ex.what()
                      << "\n";
            return 1;
        }
    }

#endif  // KYTHIRA_HAS_OPENSSL

    // No RPC TLS material: plain, unauthenticated TCP would let anyone who
    // can reach --rpc-port drive Raft. Refuse unless the listener is
    // loopback-only or the operator explicitly opted in.
    if (!ca_cluster_node::plaintext_rpc_permitted(cfg)) {
        std::cerr << "ca_cluster_node: refusing to start: Raft RPC would be plaintext on "
                  << cfg.rpc_address << ":" << cfg.rpc_port
                  << " (no --rpc-tls-cert/--rpc-tls-key given, and no persisted peer certificate "
                     "found under --data-dir).\n"
                     "  Provision the RPC bootstrap credential and pass --rpc-tls-cert/"
                     "--rpc-tls-key, bind --rpc-address to loopback for single-host use, or pass "
                     "--allow-plaintext-rpc (or set CA_CLUSTER_ALLOW_PLAINTEXT_RPC=1) to accept "
                     "unauthenticated Raft RPC on a trusted network.\n";
        return 1;
    }
    std::cerr << "ca_cluster_node: WARNING: Raft RPC is PLAINTEXT and UNAUTHENTICATED on "
              << cfg.rpc_address << ":" << cfg.rpc_port
              << (cfg.allow_plaintext_rpc ? " (plaintext opted in)" : " (loopback only)")
              << "; any process that can reach this port can drive Raft\n";

    return run_ca_cluster_node<ca_cluster_node::ca_cluster_raft_types_plain>(
        std::move(cfg), std::move(unseal_passphrase));
}
