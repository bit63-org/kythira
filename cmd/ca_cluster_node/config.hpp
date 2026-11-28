// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef KYTHIRA_HAS_OPENSSL
#include <raft/tls_tcp_rpc.hpp>
#endif
#include <raft/host_node_id.hpp>
#include <raft/oidc_issuer.hpp>
#include <raft/oidc_publisher.hpp>
#include <raft/oidc_token.hpp>
#include <raft/pkcs11_uri.hpp>
#include <raft/tcp_rpc.hpp>

#include "oidc_publish_store.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace ca_cluster_node {

// kythira::host_node_id: std::uint64_t, or canonical text in a build with
// KYTHIRA_NODE_ID_KIND=text (.kiro/specs/cloud-composite-node-ids/
// Requirement 10). A textual id's RPC peer identity is a URI SAN rather than
// a DNS SAN (Requirement 12).
using node_id_type = kythira::host_node_id;

// Extends chaos_node's plain peer_info with the peer's client-facing HTTP
// address — the two are not derivable from each other, and a node
// redirecting a non-leader request (Requirement 17.7) needs the *client*
// address of whichever node_id is currently leading, not its Raft RPC
// address.
struct ca_cluster_peer_info {
    node_id_type node_id;
    std::string rpc_host;
    std::uint16_t rpc_port;
    std::string http_address;  // e.g. "https://ca-node-2.internal:8443"
};

// A peer's client-facing address split into its parts. `host` has no IPv6
// brackets.
struct peer_url {
    std::string scheme;  // "http" or "https"
    std::string host;
    int port{0};
};

struct ca_cluster_node_config {
    node_id_type node_id{};
    std::string rpc_address{"0.0.0.0"};
    std::uint16_t rpc_port{7000};
    std::uint16_t http_port{8443};
    // What the client HTTP API listens on: an IP literal, "*" (IPv4 and
    // IPv6), or an /etc/hosts name of this host. See net_bind.hpp.
    std::string http_bind_address{"0.0.0.0"};
    std::string data_dir{"/var/lib/ca_cluster_node"};
    std::vector<ca_cluster_peer_info> peers;
    std::string unseal_key_file;
    bool bootstrap_ca{false};
    // --ca-hierarchy (az-cold-start Requirements 3.4 and 9.4): the leader
    // keeps an online intermediate (one year, renewed with three months
    // left) for ordinary certificates and a bootstrap intermediate (five
    // years) for bootstrap identity certificates ("profile": "bootstrap"),
    // both signed by the root. A cluster bootstrapped with it gets a
    // 20-year root. Raft peers enroll as bootstrap identities too, so the
    // root key can stay offline (docker/ca_cluster_node/README.md).
    bool ca_hierarchy{false};
    // --ca-key-uri: the CA's root key on a PKCS#11 token (virtual-hsm task
    // 13b), instead of a key sealed under the unseal key into the Raft log.
    // One URI names the library (module-path), token, PIN and key. Every
    // node needs it, since whichever leads signs.
    std::string ca_key_uri;
    std::string auth_token;
    // Set when the token came from --auth-token, which leaves it readable in
    // /proc/<pid>/cmdline and `ps` output; main() warns about it.
    bool auth_token_from_argv{false};
    std::string tls_cert_path;
    std::string tls_key_path;
    // Explicit opt-in to a plaintext client-facing HTTP API on a
    // non-loopback --http-address, and to http:// peer addresses that are
    // not loopback. The bearer token and every issued certificate cross
    // that API, so without TLS a node refuses to start unless asked.
    bool allow_plaintext_http{false};
    // CA bundle that peers' client-facing HTTPS listeners are verified
    // against when this node calls them (root fetch, enrollment, renewal).
    // Defaults to --tls-cert's own bundle: every node's listener chains to
    // the same operator root (see peer_tls_ca_file()).
    std::string peer_tls_ca_path;
    bool print_root_fingerprint{false};
    // RPC-internal mTLS (.kiro/specs/ca-cluster-rpc-mtls/, Requirement 3.1).
    // Initially points at the operator-provisioned bootstrap credential;
    // ca_cluster_node's own maintenance thread later hot-reloads the live
    // transport onto a CA-issued peer certificate persisted under
    // data_dir (Requirement 7.1) without ever touching these fields again.
    std::string rpc_tls_cert_path;
    std::string rpc_tls_key_path;
    // Explicit opt-in to plain, unauthenticated TCP for Raft RPC on a
    // non-loopback --rpc-address. Without it, a node that has no RPC TLS
    // material refuses to start (see plaintext_rpc_permitted()).
    bool allow_plaintext_rpc{false};
    // How long before its notAfter this node renews its CA-issued RPC peer
    // certificate (Requirement 7.2). Seven days leaves many maintenance
    // ticks of retry room against the default 30-day peer-cert validity
    // when the leader is briefly unreachable. Tests set it close to the
    // validity itself to force a renewal within seconds of issuance.
    std::chrono::seconds rpc_renewal_window{std::chrono::hours(24 * 7)};
    // OIDC issuer (`.kiro/specs/iam-compatible-auth/` Requirement 1). Off
    // unless --oidc-issuer-url is given; then the leader keeps a signing key
    // in the CA state machine, rotates it, and every member answers
    // /.well-known/openid-configuration and /.well-known/jwks.json.
    std::string oidc_issuer_url;
    kythira::jose::jws_alg oidc_alg{kythira::jose::jws_alg::rs256};
    // --oidc-key-uri: the PKCS#11 token (module-path, token, PIN; no key)
    // the leader makes each OIDC signing key on (virtual-hsm task 13c),
    // instead of sealing it under the unseal key into the Raft log.
    std::string oidc_key_uri;
    std::chrono::seconds oidc_key_rotation{std::chrono::hours(24 * 90)};
    std::chrono::seconds oidc_max_token_lifetime{std::chrono::hours(12)};
    // POST /v1/oidc/token (Requirements 1.6-1.8): the audiences a token may
    // name (--oidc-audience, repeatable; none refuses every request) and the
    // URI SAN prefix that marks a workload certificate (empty: node
    // certificates only).
    std::set<std::string> oidc_audiences;
    std::string oidc_workload_uri_prefix;
    // --oidc-publish-url (Requirement 1.9): the leader also uploads both
    // documents to this bucket whenever the JWKS changes. The issuer URL is
    // then the bucket's public HTTPS URL, so nothing else moves.
    std::optional<kythira::oidc::publish_target> oidc_publish_target;
    [[nodiscard]] auto oidc_enabled() const -> bool { return !oidc_issuer_url.empty(); }
    [[nodiscard]] auto oidc_rotation_config() const -> kythira::oidc::rotation_config {
        return {.rotation_period = oidc_key_rotation,
                .publish_lead = std::chrono::hours(24),
                .max_token_lifetime = oidc_max_token_lifetime};
    }
    [[nodiscard]] auto oidc_token_policy() const -> kythira::oidc::token_policy {
        kythira::oidc::token_policy p;
        p.audiences = oidc_audiences;
        p.workload_uri_prefix = oidc_workload_uri_prefix;
        p.max_lifetime = oidc_max_token_lifetime;
        return p;
    }
#ifdef KYTHIRA_HAS_OPENSSL
    // Resolved (not CLI-facing) transport config main() actually constructs
    // tls_tcp_rpc_client/server with — populated from rpc_tls_cert_path/
    // rpc_tls_key_path (or a persisted peer certificate, Requirement 7.1)
    // before run_ca_cluster_node() is instantiated.
    kythira::basic_tls_tcp_rpc_config<node_id_type> rpc_tls_config;
#endif

    // Resolved (not CLI-facing): HMAC key derived from the unseal passphrase
    // (raft::testing::derive_peer_enrollment_key), authenticating Raft peer
    // enrollment and the root certificate followers fetch from the leader.
    std::string peer_enrollment_key;
    std::chrono::milliseconds election_timeout_min{150};
    std::chrono::milliseconds election_timeout_max{300};
    std::chrono::milliseconds heartbeat_interval{50};
    // Per-RPC-call deadline (kythira::raft_configuration::_rpc_timeout,
    // include/raft/types.hpp) — same 100ms default as that struct itself,
    // so plain-TCP behavior is unchanged unless explicitly overridden.
    // Operators enabling --rpc-tls-cert/--rpc-tls-key SHOULD raise this:
    // every RPC call under RPC TLS pays a full TLS handshake (asymmetric
    // crypto, no session reuse across the per-call-connect transport
    // model — see include/raft/tls_tcp_rpc.hpp), which can plausibly
    // exceed 100ms under real host contention, causing the client to give
    // up on an RPC the server is still legitimately processing.
    std::chrono::milliseconds rpc_timeout{100};

    // All node IDs in the cluster (self + peers) — for set_cluster_configuration().
    [[nodiscard]] auto all_node_ids() const -> std::vector<node_id_type> {
        std::vector<node_id_type> ids;
        ids.push_back(node_id);
        for (const auto& p : peers) ids.push_back(p.node_id);
        return ids;
    }

    // Client-facing HTTP address of `id`, for building a Requirement 17.7
    // redirect Location header. std::nullopt if `id` names neither this node
    // nor a configured peer.
    [[nodiscard]] auto http_address_for(const node_id_type& id) const
        -> std::optional<std::string> {
        for (const auto& p : peers) {
            if (p.node_id == id) return p.http_address;
        }
        return std::nullopt;
    }
};

namespace detail {

// Parses one "<node_id>:<rpc_host>:<rpc_port>@<http_address>" token. The '@'
// separator (rather than a 4th ':'-delimited field) is required because
// http_address is itself "scheme://host:port" and already contains colons.
// <node_id> is a decimal integer or, in a text build, canonical composite
// text, whose own two ':' are part of it (kythira::split_leading_node_id).
[[nodiscard]] inline auto parse_peer_token(const std::string& tok) -> ca_cluster_peer_info {
    auto at = tok.find('@');
    if (at == std::string::npos) {
        throw std::invalid_argument(
            "ca_cluster_node: malformed --peers token (missing '@<http_address>'): " + tok);
    }
    std::string rpc_part = tok.substr(0, at);
    std::string http_address = tok.substr(at + 1);
    if (http_address.empty()) {
        throw std::invalid_argument(
            "ca_cluster_node: malformed --peers token (empty http_address): " + tok);
    }

    auto split = kythira::split_leading_node_id(rpc_part);
    auto host_port = split ? std::string(split->second) : std::string{};
    auto colon = host_port.find(':');
    if (!split || colon == std::string::npos) {
        throw std::invalid_argument(
            "ca_cluster_node: malformed --peers token (expected id:host:port@http): " + tok);
    }
    auto id = kythira::parse_host_peer_node_id(split->first);
    if (!id) {
        throw std::invalid_argument("ca_cluster_node: --peers token " + tok + ": " + id.error());
    }

    ca_cluster_peer_info p;
    p.node_id = std::move(id).value();
    p.rpc_host = host_port.substr(0, colon);
    p.rpc_port = static_cast<std::uint16_t>(std::stoul(host_port.substr(colon + 1)));
    p.http_address = http_address;
    return p;
}

[[nodiscard]] inline auto parse_peers(const std::string& raw) -> std::vector<ca_cluster_peer_info> {
    std::vector<ca_cluster_peer_info> peers;
    std::stringstream ss(raw);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        if (!tok.empty()) peers.push_back(parse_peer_token(tok));
    }
    return peers;
}

}  // namespace detail

// Whether a node with no RPC TLS material may fall back to plain TCP.
// Plaintext Raft RPC lets anyone who can reach the port send AppendEntries
// or InstallSnapshot, so it is allowed only when the operator asked for it
// or when the listener is bound to loopback only (127.0.0.0/8, ::1, or a
// name such as "localhost" that /etc/hosts maps only to those) and so unreachable
// off-host.
[[nodiscard]] inline auto plaintext_rpc_permitted(const ca_cluster_node_config& cfg) -> bool {
    return cfg.allow_plaintext_rpc ||
           kythira::tcp_detail::is_loopback_bind_address(cfg.rpc_address);
}

// Whether the client-facing HTTP API may run without TLS: only when the
// operator asked for it, or when it listens on loopback only and so is
// unreachable off-host (the same rule as plaintext_rpc_permitted()).
[[nodiscard]] inline auto plaintext_http_permitted(const ca_cluster_node_config& cfg) -> bool {
    return cfg.allow_plaintext_http ||
           kythira::tcp_detail::is_loopback_bind_address(cfg.http_bind_address);
}

// Splits "http(s)://host:port" (host may be a bracketed IPv6 literal).
// Throws std::invalid_argument for any other shape: a peer address without
// an explicit scheme used to be dialled as plain HTTP whatever it said.
[[nodiscard]] inline auto parse_peer_url(const std::string& url) -> peer_url {
    peer_url out;
    auto scheme_end = url.find("://");
    if (scheme_end == std::string::npos) {
        throw std::invalid_argument("peer http_address '" + url +
                                    "' must start with http:// or https://");
    }
    out.scheme = url.substr(0, scheme_end);
    if (out.scheme != "http" && out.scheme != "https") {
        throw std::invalid_argument("peer http_address '" + url +
                                    "' must start with http:// or https://");
    }
    auto rest = url.substr(scheme_end + 3);
    if (auto slash = rest.find('/'); slash != std::string::npos) rest = rest.substr(0, slash);
    const int default_port = out.scheme == "https" ? 443 : 80;
    try {
        if (rest.starts_with('[')) {
            auto close = rest.find(']');
            if (close == std::string::npos) throw std::invalid_argument("unterminated '['");
            out.host = rest.substr(1, close - 1);
            out.port = close + 1 < rest.size() && rest[close + 1] == ':'
                           ? std::stoi(rest.substr(close + 2))
                           : default_port;
        } else if (auto colon = rest.rfind(':'); colon != std::string::npos) {
            out.host = rest.substr(0, colon);
            out.port = std::stoi(rest.substr(colon + 1));
        } else {
            out.host = rest;
            out.port = default_port;
        }
    } catch (const std::exception&) {
        throw std::invalid_argument("peer http_address '" + url + "' has an invalid host or port");
    }
    if (out.host.empty() || out.port <= 0 || out.port > 65535) {
        throw std::invalid_argument("peer http_address '" + url + "' has an invalid host or port");
    }
    return out;
}

// The CA bundle peers' HTTPS listeners are verified against: --peer-tls-ca
// if given, else this node's own --tls-cert bundle (whose root every node's
// listener certificate shares). Empty when neither exists.
[[nodiscard]] inline auto peer_tls_ca_file(const ca_cluster_node_config& cfg) -> std::string {
    return cfg.peer_tls_ca_path.empty() ? cfg.tls_cert_path : cfg.peer_tls_ca_path;
}

// Checks every peer's client-facing address can be called securely. Peers
// carry enrollment requests and the RPC trust state over that link, and it
// used to be plain HTTP (or HTTPS with verification off) to any address. An
// https:// peer needs a CA bundle to verify it against; an http:// peer is
// allowed only on loopback or with --allow-plaintext-http. Returns the
// first problem, or std::nullopt.
[[nodiscard]] inline auto peer_http_security_error(const ca_cluster_node_config& cfg)
    -> std::optional<std::string> {
    for (const auto& p : cfg.peers) {
        peer_url url;
        try {
            url = parse_peer_url(p.http_address);
        } catch (const std::invalid_argument& e) {
            return e.what();
        }
        if (url.scheme == "https" && peer_tls_ca_file(cfg).empty()) {
            return "peer " + kythira::host_node_id_text(p.node_id) + " is https:// (" +
                   p.http_address +
                   ") but there is no CA bundle to verify it with: pass --tls-cert/--tls-key "
                   "or --peer-tls-ca";
        }
        if (url.scheme == "http" && !cfg.allow_plaintext_http &&
            !kythira::tcp_detail::is_loopback_bind_address(url.host)) {
            return "peer " + kythira::host_node_id_text(p.node_id) + " is plaintext http:// (" +
                   p.http_address +
                   ") off loopback: use https://, or pass --allow-plaintext-http (or set "
                   "CA_CLUSTER_ALLOW_PLAINTEXT_HTTP=1) on a trusted network";
        }
    }
    return std::nullopt;
}

[[noreturn]] inline void usage_error(const std::string& message) {
    std::cerr
        << "ca_cluster_node: " << message << "\n\n"
        << "Usage: ca_cluster_node --node-id <id> --rpc-port <n> --http-port <n>\n"
        << "                       --data-dir <path> --unseal-key-file <path>\n"
        << "                       --peers <id>:<rpc_host>:<rpc_port>@<http_address>[,...]\n"
        << "                       [--rpc-address <addr>] [--http-address <addr>]\n"
        << "                       [--bootstrap-ca] [--ca-hierarchy] [--ca-key-uri <pkcs11 URI>]\n"
        << "                       [--tls-cert <path> --tls-key <path>] [--peer-tls-ca <path>]\n"
        << "                       [--rpc-tls-cert <path> --rpc-tls-key <path>]\n"
        << "                       [--allow-plaintext-rpc] [--allow-plaintext-http]\n"
        << "                       [--rpc-renewal-window-secs <n>]\n"
        << "                       [--oidc-issuer-url <https url> [--oidc-alg RS256|ES256]\n"
        << "                        [--oidc-key-uri <pkcs11 token URI>]\n"
        << "                        [--oidc-key-rotation-days <n>]\n"
        << "                        [--oidc-max-token-lifetime-secs <n>]\n"
        << "                        [--oidc-audience <aud>]... [--oidc-workload-uri-prefix "
           "<uri>]]\n"
        << "                       [--auth-token <token>]  (prefer $CA_SERVICE_AUTH_TOKEN)\n"
        << "                       [--print-root-fingerprint]\n"
        << "\n"
        << "Node ids (KYTHIRA_NODE_ID_KIND=" << kythira::host_node_id_kind << "): "
        << (kythira::host_node_id_is_text
                ? "canonical composite text (<provider>:<scope>:<native>) or a decimal\n"
                  "integer; --node-id also takes metadata:<aws|alibaba|azure|gcp|oci>.\n"
                : "decimal integers.\n");
    std::exit(1);
}

[[nodiscard]] inline auto config_from_args(int argc, char** argv) -> ca_cluster_node_config {
    ca_cluster_node_config cfg;
    bool saw_node_id = false;
    bool saw_data_dir = false;
    bool saw_unseal_key_file = false;
    std::string node_id_text;

    auto env_or = [](const char* key, const char* fallback) -> std::string {
        const char* v = std::getenv(key);
        return (v != nullptr && *v != '\0') ? v : fallback;
    };

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) usage_error("missing value for " + arg);
            return argv[++i];
        };
        if (arg == "--node-id") {
            node_id_text = next();
            saw_node_id = true;
        } else if (arg == "--rpc-address") {
            cfg.rpc_address = next();
        } else if (arg == "--rpc-port") {
            cfg.rpc_port = static_cast<std::uint16_t>(std::stoul(next()));
        } else if (arg == "--http-address") {
            cfg.http_bind_address = next();
        } else if (arg == "--http-port") {
            cfg.http_port = static_cast<std::uint16_t>(std::stoul(next()));
        } else if (arg == "--data-dir") {
            cfg.data_dir = next();
            saw_data_dir = true;
        } else if (arg == "--peers") {
            cfg.peers = detail::parse_peers(next());
        } else if (arg == "--unseal-key-file") {
            cfg.unseal_key_file = next();
            saw_unseal_key_file = true;
        } else if (arg == "--bootstrap-ca") {
            cfg.bootstrap_ca = true;
        } else if (arg == "--ca-hierarchy") {
            cfg.ca_hierarchy = true;
        } else if (arg == "--ca-key-uri") {
            cfg.ca_key_uri = next();
        } else if (arg == "--auth-token") {
            cfg.auth_token = next();
            cfg.auth_token_from_argv = true;
        } else if (arg == "--tls-cert") {
            cfg.tls_cert_path = next();
        } else if (arg == "--tls-key") {
            cfg.tls_key_path = next();
        } else if (arg == "--rpc-tls-cert") {
            cfg.rpc_tls_cert_path = next();
        } else if (arg == "--rpc-tls-key") {
            cfg.rpc_tls_key_path = next();
        } else if (arg == "--allow-plaintext-rpc") {
            cfg.allow_plaintext_rpc = true;
        } else if (arg == "--allow-plaintext-http") {
            cfg.allow_plaintext_http = true;
        } else if (arg == "--peer-tls-ca") {
            cfg.peer_tls_ca_path = next();
        } else if (arg == "--rpc-renewal-window-secs") {
            cfg.rpc_renewal_window = std::chrono::seconds(std::stoll(next()));
            if (cfg.rpc_renewal_window <= std::chrono::seconds::zero()) {
                usage_error("--rpc-renewal-window-secs must be positive");
            }
        } else if (arg == "--oidc-issuer-url") {
            cfg.oidc_issuer_url = next();
            if (auto err = kythira::oidc::issuer_url_error(cfg.oidc_issuer_url)) {
                usage_error("--oidc-issuer-url: " + *err);
            }
        } else if (arg == "--oidc-alg") {
            // Requirement 1.3: RS256 by default, ES256 as the option.
            const auto name = next();
            if (name == "RS256") {
                cfg.oidc_alg = kythira::jose::jws_alg::rs256;
            } else if (name == "ES256") {
                cfg.oidc_alg = kythira::jose::jws_alg::es256;
            } else {
                usage_error("--oidc-alg must be RS256 or ES256");
            }
        } else if (arg == "--oidc-key-uri") {
            cfg.oidc_key_uri = next();
        } else if (arg == "--oidc-key-rotation-days") {
            const auto days = std::stoll(next());
            // A successor is published a day before it signs, so a period of
            // a day or less would never let one key finish its notice.
            if (days < 2 || days > 3650) {
                usage_error("--oidc-key-rotation-days must be between 2 and 3650");
            }
            cfg.oidc_key_rotation = std::chrono::hours(24 * days);
        } else if (arg == "--oidc-max-token-lifetime-secs") {
            const auto secs = std::stoll(next());
            // Requirement 1.8: at most 12 hours.
            if (secs < 60 || secs > 12 * 3600) {
                usage_error("--oidc-max-token-lifetime-secs must be between 60 and 43200");
            }
            cfg.oidc_max_token_lifetime = std::chrono::seconds(secs);
        } else if (arg == "--oidc-audience") {
            const auto aud = next();
            if (aud.empty()) {
                usage_error("--oidc-audience must not be empty");
            }
            cfg.oidc_audiences.insert(aud);
        } else if (arg == "--oidc-publish-url") {
            auto parsed = kythira::oidc::parse_publish_url(next());
            if (const auto* err = std::get_if<std::string>(&parsed)) {
                usage_error("--oidc-publish-url: " + *err);
            }
            cfg.oidc_publish_target = std::get<kythira::oidc::publish_target>(parsed);
            const auto provider = oidc_publish_provider(cfg.oidc_publish_target->provider);
            if (!provider.available) {
                usage_error("--oidc-publish-url: this build cannot write to " +
                            cfg.oidc_publish_target->provider + " (needs " +
                            std::string(provider.needs) + ")");
            }
        } else if (arg == "--oidc-workload-uri-prefix") {
            cfg.oidc_workload_uri_prefix = next();
            if (auto err = kythira::oidc::workload_prefix_error(cfg.oidc_workload_uri_prefix)) {
                usage_error("--oidc-workload-uri-prefix: " + *err);
            }
        } else if (arg == "--print-root-fingerprint") {
            cfg.print_root_fingerprint = true;
        } else if (arg == "--election-timeout-min-ms") {
            cfg.election_timeout_min = std::chrono::milliseconds(std::stoll(next()));
        } else if (arg == "--election-timeout-max-ms") {
            cfg.election_timeout_max = std::chrono::milliseconds(std::stoll(next()));
        } else if (arg == "--heartbeat-interval-ms") {
            cfg.heartbeat_interval = std::chrono::milliseconds(std::stoll(next()));
        } else if (arg == "--rpc-timeout-ms") {
            cfg.rpc_timeout = std::chrono::milliseconds(std::stoll(next()));
        } else if (arg == "-h" || arg == "--help") {
            usage_error("");
        } else {
            usage_error("unrecognized argument: " + arg);
        }
    }

    if (!cfg.tls_cert_path.empty() != !cfg.tls_key_path.empty()) {
        usage_error("--tls-cert and --tls-key must be given together");
    }
    if (!cfg.rpc_tls_cert_path.empty() != !cfg.rpc_tls_key_path.empty()) {
        usage_error("--rpc-tls-cert and --rpc-tls-key must be given together");
    }
    if (!cfg.oidc_enabled() && (!cfg.oidc_audiences.empty() ||
                                !cfg.oidc_workload_uri_prefix.empty() || cfg.oidc_publish_target)) {
        usage_error(
            "--oidc-audience, --oidc-workload-uri-prefix and --oidc-publish-url need "
            "--oidc-issuer-url");
    }
    if (cfg.print_root_fingerprint) {
        // Requirement 19.2: prints the fingerprint and exits without binding
        // any port or touching Raft/CA state — none of node-id/data-dir/
        // unseal-key/auth-token are needed for that.
        if (cfg.tls_cert_path.empty()) {
            usage_error(
                "--print-root-fingerprint requires --tls-cert/--tls-key (nothing to fingerprint "
                "without TLS configured)");
        }
        return cfg;
    }

    if (!saw_node_id) usage_error("--node-id is required");
    // Resolved after every flag is read, so a metadata:<provider> lookup
    // (the only form that touches the network) runs only for a command line
    // that is otherwise valid.
    auto node_id = kythira::parse_host_node_id(node_id_text);
    if (!node_id) usage_error("--node-id: " + node_id.error());
    cfg.node_id = std::move(node_id).value();
    try {
        (void)kythira::tcp_detail::resolve_bind_addresses(cfg.rpc_address, "--rpc-address");
        (void)kythira::tcp_detail::resolve_bind_addresses(cfg.http_bind_address, "--http-address");
    } catch (const std::invalid_argument& e) {
        usage_error(e.what());
    }
    if (!cfg.allow_plaintext_rpc) {
        cfg.allow_plaintext_rpc = env_or("CA_CLUSTER_ALLOW_PLAINTEXT_RPC", "") == "1";
    }
    if (!cfg.allow_plaintext_http) {
        cfg.allow_plaintext_http = env_or("CA_CLUSTER_ALLOW_PLAINTEXT_HTTP", "") == "1";
    }
    if (!saw_data_dir) cfg.data_dir = env_or("CA_CLUSTER_DATA_DIR", cfg.data_dir.c_str());
    if (!saw_unseal_key_file) {
        cfg.unseal_key_file = env_or("CA_CLUSTER_UNSEAL_KEY_FILE", "");
    }
    if (cfg.unseal_key_file.empty()) {
        usage_error("--unseal-key-file (or $CA_CLUSTER_UNSEAL_KEY_FILE) is required");
    }
    if (cfg.ca_key_uri.empty()) {
        cfg.ca_key_uri = env_or("CA_CLUSTER_CA_KEY_URI", "");
    }
    if (!cfg.ca_key_uri.empty()) {
        try {
            const auto u = kythira::pkcs11::uri::parse(cfg.ca_key_uri);
            if (!u.module_path) {
                usage_error("--ca-key-uri needs module-path= (the PKCS#11 library)");
            }
            if (!u.token && !u.serial) {
                usage_error("--ca-key-uri needs token= or serial=");
            }
            if (!u.object && !u.id) {
                usage_error("--ca-key-uri needs object= or id= (the CA key)");
            }
            if (!u.pin_source && !u.pin_value) {
                usage_error("--ca-key-uri needs pin-source= (or pin-value=)");
            }
        } catch (const kythira::pkcs11::uri_error& e) {
            usage_error(std::string("--ca-key-uri: ") + e.what());
        }
    }
    if (cfg.oidc_key_uri.empty()) {
        cfg.oidc_key_uri = env_or("CA_CLUSTER_OIDC_KEY_URI", "");
    }
    if (!cfg.oidc_key_uri.empty()) {
        if (!cfg.oidc_enabled()) {
            usage_error("--oidc-key-uri needs --oidc-issuer-url");
        }
        try {
            const auto u = kythira::pkcs11::uri::parse(cfg.oidc_key_uri);
            if (!u.module_path) {
                usage_error("--oidc-key-uri needs module-path= (the PKCS#11 library)");
            }
            if (!u.token && !u.serial) {
                usage_error("--oidc-key-uri needs token= or serial=");
            }
            if (u.object || u.id) {
                usage_error("--oidc-key-uri names a token, not a key (no object= or id=)");
            }
            if (!u.pin_source && !u.pin_value) {
                usage_error("--oidc-key-uri needs pin-source= (or pin-value=)");
            }
        } catch (const kythira::pkcs11::uri_error& e) {
            usage_error(std::string("--oidc-key-uri: ") + e.what());
        }
    }
    if (cfg.auth_token.empty()) {
        cfg.auth_token = env_or("CA_SERVICE_AUTH_TOKEN", "");
    }
    if (cfg.auth_token.empty()) {
        usage_error("$CA_SERVICE_AUTH_TOKEN (or --auth-token) is required (fail closed)");
    }
    if (auto err = peer_http_security_error(cfg)) usage_error(*err);

    return cfg;
}

}  // namespace ca_cluster_node
