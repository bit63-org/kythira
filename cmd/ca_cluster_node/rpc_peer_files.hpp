// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The unseal key file and the RPC peer identity files under --data-dir: the
// helpers main.cpp needs to choose a transport before it calls
// run_ca_cluster_node, kept apart from run_ca_cluster_node_impl.hpp so that
// main.cpp does not parse the Raft stack.

#pragma once

#include "config.hpp"

#include <raft/ca_http_helpers.hpp>
#include <raft/pkcs11_sealed_secret.hpp>

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <string>

namespace ca_cluster_node {

inline auto read_unseal_key(const std::string& path) -> std::string {
    // Plain (the first line), or sealed under a token key (task 13c).
    return kythira::pkcs11::read_secret_file(path, "--unseal-key-file");
}

#ifdef KYTHIRA_HAS_OPENSSL

// ── RPC peer identity persistence (Requirement 7.1) ─────────────────────────
//
// Persisted under --data-dir alongside the existing Raft log/snapshot
// storage, in the same directory tree file_persistence_engine already
// writes to. Three files, not two: the CA root PEM is persisted alongside
// the node's own cert/key because a restarted node's RPC transport must be
// able to verify OTHER peers' CA-issued certificates immediately — before
// any Raft communication has succeeded, since establishing that
// communication is exactly what the transport's trust policy gates. This
// is necessary implementation detail beyond Requirement 7.1's literal text
// ("certificate/key"), not scope creep: without it, a restarted
// already-cutover node would have its own valid identity but no way to
// evaluate a peer's, defeating Property 5.
inline auto rpc_peer_cert_path(const std::string& data_dir) -> std::string {
    return data_dir + "/rpc_peer_cert.pem";
}
inline auto rpc_peer_key_path(const std::string& data_dir) -> std::string {
    return data_dir + "/rpc_peer_key.pem";
}
inline auto rpc_peer_root_path(const std::string& data_dir) -> std::string {
    return data_dir + "/rpc_ca_root.pem";
}
// Present once this node has seen every cluster member enroll a CA-issued
// peer identity. A restart then trusts the cluster root alone instead of
// re-admitting the shared bootstrap credential (which identifies no
// particular node, so a holder of it could speak as any node).
inline auto rpc_cutover_marker_path(const std::string& data_dir) -> std::string {
    return data_dir + "/rpc_cutover_finalized";
}

inline auto read_whole_file(const std::string& path) -> std::optional<std::string> {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        return std::nullopt;
    }
    std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (content.empty()) {
        return std::nullopt;
    }
    return content;
}

// Requirement 5.1's "still-valid" check: the persisted cert exists, parses,
// and has not yet expired. Renewal well before actual expiry is
// maybe_renew_rpc_identity()'s job (Requirement 7.2) — this is only the
// "is it usable at all right now" gate for maybe_acquire_rpc_identity()'s
// no-op check and for deciding the node's startup identity.
inline auto have_valid_persisted_peer_cert(const std::string& data_dir) -> bool {
    auto cert_pem = read_whole_file(rpc_peer_cert_path(data_dir));
    auto key_pem = read_whole_file(rpc_peer_key_path(data_dir));
    auto root_pem = read_whole_file(rpc_peer_root_path(data_dir));
    if (!cert_pem.has_value() || !key_pem.has_value() || !root_pem.has_value()) {
        return false;
    }

    BIO* bio = BIO_new_mem_buf(cert_pem->data(), static_cast<int>(cert_pem->size()));
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (cert == nullptr) {
        return false;
    }
    bool not_expired = X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
    X509_free(cert);
    return not_expired;
}

// Every configured node's reserved peer name, mapped to its node id — the
// only CA-chained certificates RPC TLS accepts, each bound to the node it
// names (tls_rpc_trust_policy::peer_node_ids).
inline auto cluster_peer_node_ids(const ca_cluster_node::ca_cluster_node_config& cfg)
    -> std::map<std::string, node_id_type> {
    std::map<std::string, node_id_type> ids;
    for (const auto& id : cfg.all_node_ids()) {
        ids[raft::testing::peer_identity_name(id)] = id;
    }
    return ids;
}

#endif  // KYTHIRA_HAS_OPENSSL

}  // namespace ca_cluster_node
