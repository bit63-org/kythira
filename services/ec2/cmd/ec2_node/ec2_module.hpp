// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file ec2_module.hpp
/// @brief The EC2 module, number 11, on kythira_node's host: the data and
///        fleet layers and the volume group (`.kiro/specs/ec2-compatible-api/`
///        tasks 12a-1 to 12a-3b, Requirements 5.1-5.7, 6.1-6.4, 9.3-9.5, 15.6).
///
/// `ec2_node` runs it when `KYTHIRA_NODE_ID` is set. The data groups
/// (ec2_data_groups.hpp: catalog, account, network, server, volume) are Raft groups on the
/// node's multi-raft host, voted by every member of `KYTHIRA_NODE_PEERS`
/// (this node alone without it), their logs and snapshots under the data
/// directory's raft/<group>/. The EC2 API is served on `EC2_LISTEN` by the
/// same front end as without a data layer, its stores over the groups. A
/// member that does not lead a group forwards each command for it to the
/// leader's listener (ec2_forward.hpp) and answers once its own replica has
/// caught up; describes read this member's replica.
///
/// Settings: the `KYTHIRA_NODE_*` of every node daemon, the `EC2_*` of
/// ec2_node_options.hpp, and:
///   EC2_FORWARD_SECRET      the secret forwarded commands are signed with,
///                           the same on every member (required with more
///                           than one member)
///   EC2_PEER_URLS           id=scheme://host:port of each member's EC2
///                           listener [each member's Raft host, this
///                           member's EC2 port]
///   EC2_FORWARD_CA          the CA the members' EC2 listener certificates
///                           chain to [KYTHIRA_NODE_TLS_CA]
///   EC2_PROPOSE_TIMEOUT_MS  how long a command waits to commit [5000]
///   KYTHIRA_ELECTION_TIMEOUT_MIN_MS / _MAX_MS, KYTHIRA_HEARTBEAT_INTERVAL_MS,
///   KYTHIRA_RPC_TIMEOUT_MS  the groups' Raft timing [500 / 1000 / 100 / 1000]
///   KYTHIRA_LOG_LEVEL       trace|debug|info|warning|error|critical [warning]
///
/// The fleet layer (task 12a-2, ec2_fleet_layer.hpp), each part off unless
/// set:
///   EC2_LINK_PORT           helm's management link (ec2_link_listener.hpp),
///                           on EC2_LISTEN's host; needs EC2_LINK_CA, the CA
///                           helm's link certificates chain to, and serves
///                           EC2_LINK_CERT / EC2_LINK_KEY [KYTHIRA_NODE_TLS_*]
///   EC2_ADMIN_PORT          the internal mutual-TLS listener for the admin
///                           calls, to the URI SANs EC2_ADMIN_CLIENTS lists
///                           (comma-separated) whose certificates chain to
///                           EC2_ADMIN_CA [KYTHIRA_NODE_TLS_CA]
///   EC2_HELM_CLIENTS        the URI SANs (comma-separated) that may call
///                           the helm relay (ec2_helm_relay.hpp) on the
///                           admin listener: kythira metal's nodes, whose
///                           certificates must chain to EC2_ADMIN_CA too.
///                           The two lists are separate: an admin client
///                           cannot order host power, nor metal register
///                           servers or rotate keys
///   EC2_SIGNER_PKCS11_URI   the PKCS#11 token of the controller's Ed25519
///                           keys (module-path, token, pin-value or
///                           pin-source); without it nothing is signed
///   EC2_STORAGE_CA_CERT / _KEY  the storage CA that answers role
///                           certificate requests; without it none are
///   EC2_FLEET_INTERVAL_MS   how often the server group's leader signs and
///                           answers [500]
///   EC2_PROFILE             the cluster's EC2 profile switches
///                           (`switch = value`, split by `;`); the fleet
///                           layer takes `accept-direct-drives` and
///                           `accept-host-storage-vm` as the storage
///                           policy's starting settings [both off]
///
/// The volume group (task 12a-3b, ec2_volume_host.hpp): its leader runs
/// antikythera's hold volume master; every other member sends the volume
/// operations' backend calls there (ec2_volume_forward.hpp), signed as
/// forwarded commands are. What the master releases reaches the servers
/// through the server group and the link (ec2_volume_link.hpp, task
/// 12a-3c): configs and ops signed into their outboxes, volume keys
/// sealed by KMS, lease grants answered to the primary's fleet node.
/// Storage servers join the master with the admin call AddStorageServer.
/// When EC2_VOLUME_BACKENDS gives a class to khold, khold's controller runs
/// beside the master on the same leader over the group's khold record space
/// (ec2_khold.hpp, task 12a-3d); its layouts go out as the master's configs
/// do, and khold nodes join it with AddStorageServer Backend "khold". A
/// build without the khold module refuses that setting.
///   EC2_KMS_ENDPOINT        host:port of a KMS listener; the volume
///                           operations are served only with it (their
///                           lineage keys, ec2_lineage_keys.hpp)
///   EC2_KMS_SERVICE_ARN     EC2's principal ARN in its own service
///                           account, the lineage keys' owner (required
///                           with EC2_KMS_ENDPOINT)
///   AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN
///                           that principal's credentials; the KMS must
///                           trust it as a service (KYTHIRA_KMS_TRUSTED_SERVICES)
///   EC2_KMS_REGION          the KMS's region [EC2_REGION]
///   EC2_KMS_CA              the CA its certificate chains to [KYTHIRA_NODE_TLS_CA]
///   EC2_VOLUME_INTERVAL_MS  how often the volume master ticks [100]
///
/// Snapshots, fast snapshot restores and copies (ec2_snapshots.hpp) and the
/// AMIs (ec2_images.hpp, in the catalog group's images part) are served
/// with the volume operations (task 12). The volume group's leader sweeps
/// every 30 s: deleted snapshots the backend has swept, unused lineages,
/// old volume and image records.
///   EC2_IMAGE_STORE         ID=PATH: the region's image store, in the
///                           file format oar-blk and khold_node read
///                           (ec2_image_manifests.hpp); RegisterImage
///                           ImageLocation reads manifests there. Unset:
///                           ImageLocation is refused. Needs khold
///                           and its object store client.
///
/// Built only under `KYTHIRA_EC2_FLEET` (every data group's parts must be
/// the same on every member) with a future backend and the Beast transport.

#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_fleet_layer.hpp>
#include <kythira/ec2/ec2_forward.hpp>
#include <kythira/ec2/ec2_helm_relay.hpp>
#include <kythira/ec2/ec2_images.hpp>
#include <kythira/ec2/ec2_kms_client.hpp>
#include <kythira/ec2/ec2_lineage_keys.hpp>
#include <kythira/ec2/ec2_link_listener.hpp>
#include <kythira/ec2/ec2_listener.hpp>
#include <kythira/ec2/ec2_node_options.hpp>
#include <kythira/ec2/ec2_profile.hpp>
#include <kythira/ec2/ec2_raft.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_snapshots.hpp>
#include <kythira/ec2/ec2_volume_forward.hpp>
#include <kythira/ec2/ec2_volume_host.hpp>
#include <kythira/ec2/ec2_volume_link.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#if KYTHIRA_EC2_KHOLD
#include "ec2_khold.hpp"
#endif
#if KYTHIRA_EC2_IMAGE_STORE
#include "ec2_image_manifests.hpp"
#endif

#include <raft/beast_https_server.hpp>
#include <raft/host_node_id.hpp>
#include <raft/kms_https_client.hpp>
#include <raft/kythira_node_host.hpp>
#include <raft/mtls_https_client.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/node_core.hpp>
#include <raft/service_module.hpp>
#include <raft/static_keys_file.hpp>

#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2_node {

namespace sn = kythira::service_node;
namespace e = kythira::ec2;

namespace module_detail {

[[nodiscard]] inline auto read_file(const std::string& path, std::string_view what) -> std::string {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::invalid_argument("cannot read " + std::string(what) + " " + path);
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

[[nodiscard]] inline auto millis(std::string_view name, const std::string& v, long long min)
    -> std::chrono::milliseconds {
    const auto n = e::node_options_detail::parse_u64(v);
    if (!n || static_cast<long long>(*n) < min || *n > 3'600'000) {
        throw std::invalid_argument(std::string(name) + ": expected milliseconds from " +
                                    std::to_string(min) + ", got '" + v + "'");
    }
    return std::chrono::milliseconds(static_cast<long long>(*n));
}

[[nodiscard]] inline auto parse_level(const std::string& text) -> kythira::log_level {
    using kythira::log_level;
    for (const auto& [name, level] :
         {std::pair{"trace", log_level::trace}, std::pair{"debug", log_level::debug},
          std::pair{"info", log_level::info}, std::pair{"warning", log_level::warning},
          std::pair{"error", log_level::error}, std::pair{"critical", log_level::critical}}) {
        if (text == name) {
            return level;
        }
    }
    throw std::invalid_argument("KYTHIRA_LOG_LEVEL: unknown level '" + text + "'");
}

[[nodiscard]] inline auto port(std::string_view name, const std::string& v) -> std::uint16_t {
    const auto n = e::node_options_detail::parse_u64(v);
    if (!n || *n > 65535) {
        throw std::invalid_argument(std::string(name) + ": expected a port, got '" + v + "'");
    }
    return static_cast<std::uint16_t>(*n);
}

/// `a,b,c`, empty items dropped.
[[nodiscard]] inline auto list(std::string_view v) -> std::vector<std::string> {
    std::vector<std::string> out;
    while (!v.empty()) {
        const auto comma = v.find(',');
        if (const auto item = v.substr(0, comma); !item.empty()) {
            out.emplace_back(item);
        }
        v = comma == std::string_view::npos ? std::string_view() : v.substr(comma + 1);
    }
    return out;
}

/// `id=url,...`
[[nodiscard]] inline auto id_urls(std::string_view name, std::string_view v)
    -> std::map<std::string, std::string, std::less<>> {
    std::map<std::string, std::string, std::less<>> out;
    while (!v.empty()) {
        const auto comma = v.find(',');
        const auto item = v.substr(0, comma);
        const auto eq = item.find('=');
        const auto url = eq == std::string_view::npos ? std::string_view() : item.substr(eq + 1);
        if (eq == 0 || eq == std::string_view::npos ||
            !(url.starts_with("http://") || url.starts_with("https://"))) {
            throw std::invalid_argument(std::string(name) +
                                        ": expected id=http(s)://host:port, got '" +
                                        std::string(item) + "'");
        }
        out.insert_or_assign(std::string(item.substr(0, eq)), std::string(url));
        v = comma == std::string_view::npos ? std::string_view() : v.substr(comma + 1);
    }
    return out;
}

}  // namespace module_detail

/// The data layer's settings beyond ec2_node_options.
struct data_settings {
    kythira::host_node_id node_id{};
    std::vector<kythira::host_node_id> voters;
    std::filesystem::path data_dir;
    std::string forward_secret;
    std::string forward_ca;
    std::string tls_cert;
    std::string tls_key;
    bool plaintext = false;
    /// Each member's EC2 listener, by node id text.
    std::map<std::string, std::string, std::less<>> peer_urls;
    std::chrono::milliseconds propose_timeout{5000};
    e::ec2_raft_timing timing;
    kythira::log_level log_level = kythira::log_level::warning;

    // The fleet layer (task 12a-2).
    std::optional<std::uint16_t> link_port;  ///< helm's management link; unset: none
    std::string link_cert;
    std::string link_key;
    std::string link_ca;                      ///< the CA helm's link certificates chain to
    std::optional<std::uint16_t> admin_port;  ///< the internal mutual-TLS listener
    std::string admin_ca;
    std::vector<std::string> admin_clients;  ///< URI SANs allowed to call it
    std::vector<std::string> helm_clients;   ///< URI SANs allowed the helm relay
    std::string signer_uri;                  ///< PKCS#11 token of the controller keys
    std::string storage_ca_cert;
    std::string storage_ca_key;
    std::chrono::milliseconds fleet_interval{500};
    /// The cluster's EC2 profile (EC2_PROFILE, `switch = value` lines
    /// split by `;` or newlines). The fleet layer reads only the storage
    /// acceptance switches, which seed the data layer's storage policy.
    e::ec2_profile profile{};

    // The volume operations (task 12a-3b).
    std::string kms_endpoint;  ///< host:port of a KMS listener; unset: no volume operations
    std::string kms_region;    ///< empty: EC2_REGION
    std::string kms_ca;
    std::string kms_service_arn;
    std::string kms_access_key_id;
    std::string kms_secret_access_key;
    std::string kms_session_token;
    std::chrono::milliseconds volume_interval{100};

    // The AMIs (task 12).
    std::uint32_t image_store_id = 0;  ///< 0: no image store
    std::filesystem::path image_store;
};

/// The settings from the node's variables and the module's, with
/// `api_port` the port EC2_LISTEN names.
[[nodiscard]] inline auto data_settings_from_env(const sn::env_lookup& env, std::uint16_t api_port)
    -> data_settings {
    namespace md = module_detail;
    auto parsed = sn::node_config_from_env(env);
    if (const auto* refused = std::get_if<std::string>(&parsed)) {
        throw std::invalid_argument(*refused);
    }
    const auto node = std::get<sn::node_config>(parsed);
    data_settings s;
    auto self = kythira::parse_host_peer_node_id(node.node_id);
    if (!self) {
        throw std::invalid_argument("KYTHIRA_NODE_ID: " + self.error());
    }
    s.node_id = *self;
    s.data_dir = node.data_dir;
    s.plaintext = node.insecure_plaintext;
    s.tls_cert = node.tls_cert;
    s.tls_key = node.tls_key;
    s.forward_secret = env("EC2_FORWARD_SECRET").value_or("");
    s.forward_ca = env("EC2_FORWARD_CA").value_or(node.tls_ca);
    if (auto v = env("EC2_PROPOSE_TIMEOUT_MS")) {
        s.propose_timeout = md::millis("EC2_PROPOSE_TIMEOUT_MS", *v, 100);
    }
    if (auto v = env("KYTHIRA_ELECTION_TIMEOUT_MIN_MS")) {
        s.timing.election_timeout_min = md::millis("KYTHIRA_ELECTION_TIMEOUT_MIN_MS", *v, 10);
    }
    if (auto v = env("KYTHIRA_ELECTION_TIMEOUT_MAX_MS")) {
        s.timing.election_timeout_max = md::millis("KYTHIRA_ELECTION_TIMEOUT_MAX_MS", *v, 10);
    }
    if (auto v = env("KYTHIRA_HEARTBEAT_INTERVAL_MS")) {
        s.timing.heartbeat_interval = md::millis("KYTHIRA_HEARTBEAT_INTERVAL_MS", *v, 1);
    }
    if (auto v = env("KYTHIRA_RPC_TIMEOUT_MS")) {
        s.timing.rpc_timeout = md::millis("KYTHIRA_RPC_TIMEOUT_MS", *v, 10);
    }
    if (s.timing.election_timeout_max < s.timing.election_timeout_min) {
        throw std::invalid_argument(
            "KYTHIRA_ELECTION_TIMEOUT_MAX_MS is below KYTHIRA_ELECTION_TIMEOUT_MIN_MS");
    }
    if (auto v = env("KYTHIRA_LOG_LEVEL")) {
        s.log_level = md::parse_level(*v);
    }
    const auto urls = md::id_urls("EC2_PEER_URLS", env("EC2_PEER_URLS").value_or(""));
    const std::string scheme = s.plaintext ? "http://" : "https://";
    for (const auto& p : node.peers) {
        auto pid = kythira::parse_host_peer_node_id(p.id);
        if (!pid) {
            throw std::invalid_argument("KYTHIRA_NODE_PEERS: " + pid.error());
        }
        s.voters.push_back(*pid);
        const bool v6 = p.host.find(':') != std::string::npos;
        const auto host = v6 ? "[" + p.host + "]" : p.host;
        const auto url = urls.find(p.id);
        s.peer_urls[p.id] =
            url != urls.end() ? url->second : scheme + host + ":" + std::to_string(api_port);
    }
    if (s.voters.empty()) {
        s.voters.push_back(s.node_id);
    }
    if (auto v = env("EC2_LINK_PORT")) {
        s.link_port = md::port("EC2_LINK_PORT", *v);
        s.link_cert = env("EC2_LINK_CERT").value_or(node.tls_cert);
        s.link_key = env("EC2_LINK_KEY").value_or(node.tls_key);
        s.link_ca = env("EC2_LINK_CA").value_or("");
        if (s.link_ca.empty() || s.link_cert.empty() || s.link_key.empty()) {
            throw std::invalid_argument(
                "EC2_LINK_PORT needs EC2_LINK_CA (the CA helm's link certificates chain to) and "
                "a certificate (EC2_LINK_CERT / EC2_LINK_KEY, default KYTHIRA_NODE_TLS_*)");
        }
    }
    if (auto v = env("EC2_ADMIN_PORT")) {
        s.admin_port = md::port("EC2_ADMIN_PORT", *v);
        s.admin_ca = env("EC2_ADMIN_CA").value_or(node.tls_ca);
        s.admin_clients = md::list(env("EC2_ADMIN_CLIENTS").value_or(""));
        s.helm_clients = md::list(env("EC2_HELM_CLIENTS").value_or(""));
        if ((s.admin_clients.empty() && s.helm_clients.empty()) || s.admin_ca.empty() ||
            s.tls_cert.empty()) {
            throw std::invalid_argument(
                "EC2_ADMIN_PORT needs EC2_ADMIN_CLIENTS or EC2_HELM_CLIENTS (the URI SANs "
                "allowed to call it), a CA their certificates chain to (EC2_ADMIN_CA, default "
                "KYTHIRA_NODE_TLS_CA) and KYTHIRA_NODE_TLS_CERT");
        }
    } else if (env("EC2_HELM_CLIENTS")) {
        throw std::invalid_argument(
            "EC2_HELM_CLIENTS needs EC2_ADMIN_PORT: the helm relay is served on the admin "
            "listener");
    }
    s.signer_uri = env("EC2_SIGNER_PKCS11_URI").value_or("");
    s.storage_ca_cert = env("EC2_STORAGE_CA_CERT").value_or("");
    s.storage_ca_key = env("EC2_STORAGE_CA_KEY").value_or("");
    if (s.storage_ca_cert.empty() != s.storage_ca_key.empty()) {
        throw std::invalid_argument("EC2_STORAGE_CA_CERT and EC2_STORAGE_CA_KEY go together");
    }
    if (auto v = env("EC2_FLEET_INTERVAL_MS")) {
        s.fleet_interval = md::millis("EC2_FLEET_INTERVAL_MS", *v, 10);
    }
    if (auto v = env("EC2_PROFILE")) {
        e::ec2_profiles profiles;
        std::string_view rest = *v;
        while (!rest.empty()) {
            const auto end = rest.find_first_of(";\n");
            const auto line = rest.substr(0, end);
            rest = end == std::string_view::npos ? std::string_view() : rest.substr(end + 1);
            if (!profiles.apply(line)) {
                const auto eq = line.find('=');
                const auto why = eq == std::string_view::npos
                                     ? std::nullopt
                                     : e::ec2_profile::storage_switch_refusal(line.substr(0, eq),
                                                                              line.substr(eq + 1));
                throw std::invalid_argument(
                    "EC2_PROFILE: '" + std::string(line) +
                    "': " + why.value_or("not a cluster switch and value this build takes"));
            }
        }
        s.profile = profiles.cluster();
    }
    s.kms_endpoint = env("EC2_KMS_ENDPOINT").value_or("");
    if (!s.kms_endpoint.empty()) {
        s.kms_region = env("EC2_KMS_REGION").value_or("");
        s.kms_ca = env("EC2_KMS_CA").value_or(node.tls_ca);
        s.kms_service_arn = env("EC2_KMS_SERVICE_ARN").value_or("");
        s.kms_access_key_id = env("AWS_ACCESS_KEY_ID").value_or("");
        s.kms_secret_access_key = env("AWS_SECRET_ACCESS_KEY").value_or("");
        s.kms_session_token = env("AWS_SESSION_TOKEN").value_or("");
        if (!s.kms_service_arn.starts_with("arn:")) {
            throw std::invalid_argument(
                "EC2_KMS_SERVICE_ARN (EC2's own principal ARN in its service account, which "
                "owns the volumes' lineage keys) is required with EC2_KMS_ENDPOINT");
        }
        if (s.kms_access_key_id.empty() || s.kms_secret_access_key.empty()) {
            throw std::invalid_argument(
                "EC2_KMS_ENDPOINT: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (EC2's own "
                "credentials, a service the KMS trusts) are required");
        }
    }
    if (auto v = env("EC2_VOLUME_INTERVAL_MS")) {
        s.volume_interval = md::millis("EC2_VOLUME_INTERVAL_MS", *v, 10);
    }
    if (auto v = env("EC2_IMAGE_STORE"); v && !v->empty()) {
        const auto eq = v->find('=');
        std::uint32_t id = 0;
        const auto* end = v->data() + (eq == std::string::npos ? 0 : eq);
        const auto [ptr, ec] = std::from_chars(v->data(), end, id);
        if (eq == std::string::npos || ec != std::errc{} || ptr != end || id == 0 ||
            eq + 1 == v->size()) {
            throw std::invalid_argument(
                "EC2_IMAGE_STORE must be ID=PATH, with ID the store's number (1 or more) as "
                "the restoring nodes are configured with it");
        }
        s.image_store_id = id;
        s.image_store = v->substr(eq + 1);
    }
    // The groups hold leader leases (ec2_raft.hpp); a heartbeat that cannot
    // renew one inside the shortest election timeout, less the clock drift
    // bound (100 ms), would leave the volume master unable to grant.
    if (s.timing.heartbeat_interval + std::chrono::milliseconds(100) >=
        s.timing.election_timeout_min) {
        throw std::invalid_argument(
            "KYTHIRA_HEARTBEAT_INTERVAL_MS plus 100 ms of clock drift must stay below "
            "KYTHIRA_ELECTION_TIMEOUT_MIN_MS: the groups' leader lease is renewed by heartbeats");
    }
    if (s.voters.size() > 1 && s.forward_secret.size() < 16) {
        throw std::invalid_argument(
            "EC2_FORWARD_SECRET (at least 16 characters, the same on every member) is required "
            "with more than one member: a member forwards commands for the groups it does not "
            "lead to their leader");
    }
    return s;
}

/// The module's multi_raft types on a node whose transport is `Host`'s.
template<typename Host>
using module_host_types = e::ec2_host_types<typename Host::client_type, typename Host::view_type>;

template<typename Host> class ec2_module final : public sn::service_module<Host> {
public:
    using types = module_host_types<Host>;
    using raft_host = kythira::multi_raft<types, std::string, std::uint64_t>;
    using group_node_type = typename raft_host::group_node_type;
    using group_type = e::raft_data_group<group_node_type>;

    ec2_module() = default;
    ec2_module(const ec2_module&) = delete;
    auto operator=(const ec2_module&) -> ec2_module& = delete;
    ec2_module(ec2_module&&) = delete;
    auto operator=(ec2_module&&) -> ec2_module& = delete;
    ~ec2_module() override { stop(); }

    [[nodiscard]] auto name() const -> std::string_view override { return "ec2"; }
    [[nodiscard]] auto number() const -> std::uint8_t override { return sn::module_numbers::ec2; }
    [[nodiscard]] auto env_prefix() const -> std::string_view override { return "EC2_"; }
    /// ec2_node's own data directory (no kythira_node registration yet).
    [[nodiscard]] auto data_subdir() const -> std::string override { return {}; }

    [[nodiscard]] auto configure(const sn::env_lookup& env) -> std::optional<std::string> override {
        try {
            auto parsed = e::ec2_node_options_from_env(env);
            if (const auto* refused = std::get_if<std::string>(&parsed)) {
                return *refused;
            }
            _options = std::get<e::ec2_node_options>(parsed);
#if !KYTHIRA_EC2_KHOLD
            if (_options._volume_backends.uses(e::volume_backend_kind::khold)) {
                return "EC2_VOLUME_BACKENDS names khold, but this ec2_node was built without "
                       "the khold module (CONFIG_KHOLD)";
            }
#endif
            _settings = data_settings_from_env(env, _options._listen_port);
            _keys = kythira::aws_auth::parse_static_keys(
                module_detail::read_file(_options._static_keys_file, "EC2_STATIC_KEYS_FILE"));
            _types = e::instance_type_catalog::defaults();
            if (!_options._instance_types_file.empty()) {
                std::string bad;
                auto read = e::instance_type_catalog::parse(
                    module_detail::read_file(_options._instance_types_file,
                                             "EC2_INSTANCE_TYPES_FILE"),
                    &bad);
                if (!read) {
                    return "EC2_INSTANCE_TYPES_FILE: " + bad;
                }
                _types = std::move(*read);
            }
            if (_settings.kms_region.empty()) {
                _settings.kms_region = _options._region;
            }
            if (_settings.image_store_id != 0) {
#if KYTHIRA_EC2_IMAGE_STORE
                auto m = e::load_image_manifests(_settings.image_store_id, _settings.image_store);
                if (!m) {
                    return "EC2_IMAGE_STORE: " + m.error();
                }
                _image_manifests = std::move(*m);
#else
                return "EC2_IMAGE_STORE: this ec2_node is built without khold and its object "
                       "store client; khold restores images";
#endif
            }
            if (!_settings.signer_uri.empty()) {
                _signer = std::make_unique<e::pkcs11_ed25519_signer>(_settings.signer_uri);
            }
            if (!_settings.storage_ca_cert.empty()) {
                _storage_ca = std::make_unique<raft::testing::certificate_authority>(
                    raft::testing::certificate_authority::from_existing(
                        module_detail::read_file(_settings.storage_ca_cert, "EC2_STORAGE_CA_CERT"),
                        module_detail::read_file(_settings.storage_ca_key, "EC2_STORAGE_CA_KEY")));
            }
        } catch (const std::exception& ex) {
            return std::string(ex.what());
        }
        return std::nullopt;
    }

    /// One group of each kind, voted by every member.
    void register_groups(Host& host, const sn::group_space& space) override {
        _space = space;
        for (const auto k : e::k_data_group_kinds) {
            _kinds.insert_or_assign(space.to_host(e::data_group_id(k)), k);
        }
        _raft = std::make_unique<raft_host>(e::ec2_raft_config<types>(
            host.node_id(), typename types::network_client_type{host.client()},
            host.server_for(space), _settings.data_dir, _settings.timing, _settings.log_level,
            [kinds = _kinds](std::uint64_t group) {
                const auto it = kinds.find(group);
                return it == kinds.end() ? e::group_kind::none : it->second;
            }));
        kythira::mtls::client_config cc;
        cc.ca_path = _settings.forward_ca;
        cc.plaintext = _settings.plaintext;
        cc.client_certificate = false;  // the HMAC authenticates
        cc.timeout = _settings.propose_timeout + std::chrono::seconds(2);
        _forward_client = std::make_unique<kythira::mtls::client>(cc);
        for (const auto k : e::k_data_group_kinds) {
            const auto local = e::data_group_id(k);
            const auto id = space.to_host(local);
            if (!_raft->has_group(id)) {
                const auto r = e::kind_range(k);
                _raft->create_group(e::data_group_descriptor(
                    id,
                    kythira::shard_range<std::string>{._start = space.to_host_key(*r._start),
                                                      ._end = space.to_host_key(*r._end)},
                    _settings.voters));
            }
            auto* node = _raft->group_node(id);
            if (node == nullptr) {
                throw std::runtime_error("ec2: the " + std::string(e::group_kind_name(k)) +
                                         " group did not open on this node");
            }
            _groups.insert_or_assign(k, std::make_unique<group_type>(
                                            *node, local, _settings.propose_timeout,
                                            [this](const std::string& leader, std::uint64_t group,
                                                   const std::vector<std::byte>& command) {
                                                return forward(leader, group, command);
                                            }));
        }
        _network_store = std::make_unique<e::replicated_network_store>(
            *_groups.at(e::group_kind::catalog), *_groups.at(e::group_kind::network));
        _key_pair_store =
            std::make_unique<e::replicated_key_pair_store>(*_groups.at(e::group_kind::account));
        _settings_store =
            std::make_unique<e::replicated_settings_store>(*_groups.at(e::group_kind::account));
        auto& servers = *_groups.at(e::group_kind::server);
        _fleet_backend = std::make_unique<e::server_group_backend>(
            e::server_group_proposer(servers), e::server_group_reader(servers));
        // The link side's backend: volume reports on to the volume group's
        // leader, its lease grants back onto the link (task 12a-3c).
        _link_backend = std::make_unique<e::volume_link_backend>(
            *_fleet_backend,
            [this](std::uint64_t server, const std::vector<std::vector<std::byte>>& reports) {
                return send_volume_reports(server, reports);
            });

        // The volume group: its leader holds the master, the others send
        // the backend calls there.
        auto& volume = *_groups.at(e::group_kind::volume);
        _volume_records = std::make_unique<e::replicated_volume_record_store>(volume);
        _image_records =
            std::make_unique<e::replicated_image_store>(*_groups.at(e::group_kind::catalog));
        if (!_settings.kms_endpoint.empty()) {
            kythira::service_node::kms_https_config kc;
            kc.endpoint = "https://" + _settings.kms_endpoint;
            kc.region = _settings.kms_region;
            kc.access_key_id = _settings.kms_access_key_id;
            kc.secret_access_key = _settings.kms_secret_access_key;
            kc.session_token = _settings.kms_session_token;
            kc.tls.ca_path = _settings.kms_ca;
            kc.tls.client_certificate = false;  // SigV4 authenticates
            _kms = std::make_unique<kythira::service_node::kms_https_endpoint>(std::move(kc));
            _kms_client = std::make_unique<e::kythira_kms_client>(
                [this](std::string_view operation, std::string body) {
                    return _kms->call_as_self(operation, std::move(body));
                },
                [this](std::string_view operation, std::string body,
                       const kythira::aws_auth::principal_context& caller) {
                    kythira::service_node::kms_request r;
                    r.operation = std::string(operation);
                    r.body = std::move(body);
                    r.principal = caller;
                    r.via_service = "ec2";
                    return _kms->call(
                        kythira::service_node::caller{
                            .module = "ec2", .principal = caller.arn, .account = caller.account},
                        r);
                },
                e::kythira_kms_client_config{._service_arn = _settings.kms_service_arn});
            _lineage_keys = std::make_unique<e::lineage_keys>(*_volume_records, *_kms_client);
        }
        auto& catalog = *_groups.at(e::group_kind::catalog);
        _volume_sink = std::make_unique<e::link_volume_sink>(e::link_volume_sink_config{
            ._propose = e::server_group_proposer(servers),
            ._read = e::server_group_reader(servers),
            ._signer = _signer.get(),
            ._signing_key = [&catalog] { return e::signing_key_of(catalog); },
            ._records = _volume_records.get(),
            ._keys = _lineage_keys.get()});
        const auto now = [] {
            return std::chrono::duration_cast<e::ak_master::Time>(
                std::chrono::steady_clock::now().time_since_epoch());
        };
        kythira::hosted_block_volume_backend* khold = nullptr;
#if KYTHIRA_EC2_KHOLD
        // khold's controller over the group's khold space (task 12a-3d),
        // only when a class uses it: an idle controller would still rebuild
        // on every takeover.
        if (_options._volume_backends.uses(e::volume_backend_kind::khold)) {
            _khold = std::make_unique<ec2_khold>(volume, *_volume_sink, now);
            khold = &_khold->backend();
        }
#endif
        _volume_host = std::make_unique<e::volume_host>(
            volume, *_volume_sink, [&volume] { return volume.leads(); },
            // Grants only under the Raft leader lease (ec2_volume_master.hpp).
            [&volume] { return volume.holds_lease(); }, _options._volume_backends, now,
            e::ak_master::Timing{}, e::ak_master::Limits{}, khold);
        _volume_remote = std::make_unique<e::forwarded_volume_backend>(
            [this](const std::vector<std::byte>& call) { return forward_volume_call(call); });
        _volume_backend = std::make_unique<e::leader_volume_backend>(
            [&volume] { return volume.leads(); }, _volume_host->backend(), *_volume_remote);
    }

    void start(sn::module_registry& /*registry*/) override {
        _raft->start();
        _raft_running = true;
        _driving = true;
        _driver = std::thread([this] { drive(); });

        kythira::https::server_config hc;
        hc.bind_address = _options._listen_host;
        hc.port = _options._listen_port;
        hc.tls_cert_path = _options._tls_cert_path;
        hc.tls_key_path = _options._tls_key_path;
        hc.insecure_plaintext = _options._allow_plaintext;
        hc.max_body_bytes = _options._max_body_bytes;
        _server = std::make_unique<kythira::https::server>(
            hc,
            [this](const kythira::https::request& req, const kythira::https::request_context& ctx) {
                return handle(req, ctx);
            },
            [](bool warning, std::string_view message) {
                std::cerr << "ec2: listener: " << (warning ? "warning: " : "") << message
                          << std::endl;
            });
        // The stack needs the endpoint, which needs the port an ephemeral
        // listener knows only once started; requests wait for the stack.
        if (_options._listen_port == 0) {
            _server->start();
        }
        const auto port = _options._listen_port == 0 ? _server->port() : _options._listen_port;
        const auto endpoint =
            _options._endpoint.empty() ? "localhost:" + std::to_string(port) : _options._endpoint;
        auto stack = std::make_unique<e::ec2_region_stack>(
            e::ec2_stores{*_network_store, *_key_pair_store, *_settings_store}, _options, _keys,
            _types, endpoint, [] { return std::chrono::system_clock::now(); }, page_key());
        if (_lineage_keys) {
            _volumes = std::make_unique<e::volume_service>(
                *_network_store, *_volume_records, *_volume_backend, *_lineage_keys,
                e::region_config{
                    ._name = _options._region, ._endpoint = {}, ._zones = _options._zones},
                e::ec2_region_stack::make_sealer(page_key()),
                [defaults = &stack->ebs_defaults()](const e::call_context& c) {
                    return defaults->default_key(c);
                });
            _volumes->register_with(stack->front_end());
            const auto sealer = e::ec2_region_stack::make_sealer(page_key());
            const e::region_config region{
                ._name = _options._region, ._endpoint = {}, ._zones = _options._zones};
            _snapshots = std::make_unique<e::snapshot_service>(*_network_store, *_volume_records,
                                                               *_volume_backend, region, sealer);
            _images = std::make_unique<e::image_service>(*_network_store, *_image_records,
                                                         *_volume_records, *_volume_backend,
                                                         image_manifests(), sealer);
            _snapshots->set_in_use(
                [images = _images.get()](std::string_view account, std::uint64_t snapshot) {
                    return images->in_use(account, snapshot);
                });
            _snapshots->register_with(stack->front_end());
            _images->register_with(stack->front_end());
        }
        {
            const std::scoped_lock lock(_stack_mutex);
            _stack = std::move(stack);
        }
        _volume_loop = std::thread([this] { volume_loop(); });
        if (_options._listen_port != 0) {
            _server->start();
        }
        _api_port = port;
        start_fleet();
        _started = true;
        std::cout << "ec2 " << kythira::host_node_id_text(_settings.node_id)
                  << " ready: region=" << _options._region << " api=" << port
                  << " members=" << _settings.voters.size() << " groups=" << _groups.size()
                  << std::endl;
    }

    void drain() override {
        if (_server) {
            _server->stop();
        }
        if (_admin) {
            _admin->stop();
        }
        if (_link) {
            _link->stop();
        }
    }

    void stop() override {
        _started = false;
        drain();
        _driving.store(false, std::memory_order_release);
        if (_driver.joinable()) {
            _driver.join();
        }
        if (_fleet.joinable()) {
            _fleet.join();
        }
        if (_volume_loop.joinable()) {
            _volume_loop.join();
        }
        if (_volume_host) {
            _volume_host->stop();
        }
        // The groups stop before what reads them: stopping rejects every
        // proposal a handler may still wait on.
        if (_raft && _raft_running) {
            _raft->stop();
            _raft_running = false;
        }
    }

    [[nodiscard]] auto health() const -> sn::module_health override {
        if (!_started) {
            return {false, "not started"};
        }
        for (const auto& [k, g] : _groups) {
            if (!g->leader()) {
                return {false, std::string(e::group_kind_name(k)) + " group has no leader"};
            }
        }
        return {true, {}};
    }

    [[nodiscard]] auto metrics() const -> std::vector<sn::module_metric> override {
        std::vector<sn::module_metric> out;
        for (const auto& [k, g] : _groups) {
            const std::vector<std::pair<std::string, std::string>> labels{
                {"group", std::string(e::group_kind_name(k))}};
            out.push_back({"group_leader", g->leads() ? 1.0 : 0.0, labels});
            out.push_back({"group_applied_index", static_cast<double>(g->applied()), labels});
            out.push_back({"proposals_forwarded", static_cast<double>(g->forwarded()), labels});
            out.push_back(
                {"forwarded_not_applied_in_time", static_cast<double>(g->lagging()), labels});
        }
        if (_link) {
            out.push_back({"link_connections", static_cast<double>(_link->connections()), {}});
        }
        out.push_back({"envelopes_signed", static_cast<double>(_signed.load()), {}});
        out.push_back(
            {"role_certificates_answered", static_cast<double>(_certificates.load()), {}});
        out.push_back({"helm_relay_calls", static_cast<double>(_relayed.load()), {}});
        if (_volume_host) {
            out.push_back({"volume_master_leading", _volume_host->leading() ? 1.0 : 0.0, {}});
            out.push_back(
                {"volume_master_takeovers", static_cast<double>(_volume_host->takeovers()), {}});
            out.push_back({"volume_master_failed_takeovers",
                           static_cast<double>(_volume_host->failed_takeovers()),
                           {}});
            out.push_back(
                {"volume_frames_stored", static_cast<double>(_volume_sink->stored()), {}});
            out.push_back(
                {"volume_frames_failed", static_cast<double>(_volume_sink->failed()), {}});
            out.push_back(
                {"volume_leases_granted", static_cast<double>(_volume_sink->granted()), {}});
            out.push_back({"volume_lineage_work_deferred",
                           static_cast<double>(_volume_sink->deferred()),
                           {}});
            out.push_back(
                {"volume_reports_mastered", static_cast<double>(_volume_host->reports()), {}});
        }
#if KYTHIRA_EC2_KHOLD
        if (_khold) {
            out.push_back(
                {"khold_controller_leading", _volume_host->khold_leading() ? 1.0 : 0.0, {}});
            out.push_back({"khold_controller_failed_takeovers",
                           static_cast<double>(_volume_host->failed_khold_takeovers()),
                           {}});
            out.push_back(
                {"khold_layouts_sent", static_cast<double>(_khold->transport().layouts()), {}});
            out.push_back({"khold_volume_deleted_deferred",
                           static_cast<double>(_khold->transport().deleted()),
                           {}});
        }
#endif
        if (_link_backend) {
            out.push_back(
                {"volume_reports_forwarded", static_cast<double>(_link_backend->forwarded()), {}});
            out.push_back({"volume_reports_unanswered",
                           static_cast<double>(_link_backend->unanswered()),
                           {}});
            out.push_back({"lease_grants_sent", static_cast<double>(_link_backend->granted()), {}});
        }
        out.push_back(
            {"volume_calls_forwarded", static_cast<double>(_volume_calls_out.load()), {}});
        out.push_back({"volume_calls_served", static_cast<double>(_volume_calls_in.load()), {}});
        return out;
    }

    // ---- for tests -----------------------------------------------------------

    [[nodiscard]] auto api_port() const -> std::uint16_t { return _api_port; }
    [[nodiscard]] auto group(e::group_kind k) -> group_type& { return *_groups.at(k); }
    [[nodiscard]] auto link_port() const -> std::uint16_t { return _link ? _link->port() : 0; }
    [[nodiscard]] auto admin_port() const -> std::uint16_t { return _admin ? _admin->port() : 0; }
    /// The volume operations' backend on this member (the master here, or
    /// the leader's through the forwarding path).
    [[nodiscard]] auto volume_backend() -> e::volume_backend& { return *_volume_backend; }
    [[nodiscard]] auto volume_host() -> e::volume_host& { return *_volume_host; }
    /// AddStorageServer as the admin call makes it, without the admin
    /// listener's certificates.
    [[nodiscard]] auto register_storage_server(const e::ak_master::StorageServer& s,
                                               e::volume_backend_kind backend)
        -> e::storage_server_answer {
        return add_storage_server(s, backend);
    }

private:
    /// Every member derives the same page-token key from the shared secret,
    /// so a NextToken from one member pages on another; alone, any key.
    [[nodiscard]] auto page_key() const -> std::optional<e::page_token_key> {
        if (_settings.forward_secret.empty()) {
            return std::nullopt;
        }
        const std::string text = "kythira-ec2 page tokens\n" + _settings.forward_secret;
        e::page_token_key key{};
        SHA256(reinterpret_cast<const unsigned char*>(text.data()),  // NOLINT
               text.size(), key.data());
        return key;
    }

    /// The link listener, the admin listener and the leader's fleet pass.
    auto start_fleet() -> void {
        const auto now_ms = [] {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        };
        if (_settings.link_port) {
            e::link_listener_config lc;
            lc._bind = _options._listen_host;
            lc._port = *_settings.link_port;
            lc._cert_pem = module_detail::read_file(_settings.link_cert, "EC2_LINK_CERT");
            lc._key_pem = module_detail::read_file(_settings.link_key, "EC2_LINK_KEY");
            lc._client_ca_pem = module_detail::read_file(_settings.link_ca, "EC2_LINK_CA");
            _link = std::make_unique<e::link_listener>(std::move(lc), *_link_backend, now_ms);
            _link->start();
        }
        if (_settings.admin_port) {
            kythira::https::server_config ac;
            ac.bind_address = _options._listen_host;
            ac.port = *_settings.admin_port;
            ac.tls_cert_path = _settings.tls_cert;
            ac.tls_key_path = _settings.tls_key;
            ac.client_ca_path = _settings.admin_ca;
            _admin = std::make_unique<kythira::https::server>(
                ac,
                [this](const kythira::https::request& req,
                       const kythira::https::request_context& ctx) {
                    return handle_admin(req, ctx);
                },
                [](bool warning, std::string_view message) {
                    std::cerr << "ec2: admin listener: " << (warning ? "warning: " : "") << message
                              << std::endl;
                });
            _admin->start();
        }
        _fleet = std::thread([this] { fleet_loop(); });
    }

    /// On the server group's leader: certificate answers and signatures.
    auto fleet_loop() -> void {
        auto& servers = *_groups.at(e::group_kind::server);
        auto& catalog = *_groups.at(e::group_kind::catalog);
        while (_driving.load(std::memory_order_acquire)) {
            if (servers.leads()) {
                try {
                    (void)e::settle_storage_policy(servers, _settings.profile, now_ms());
                    const auto n =
                        e::run_fleet_pass(servers, catalog, _signer.get(), _storage_ca.get());
                    _signed += n._signed;
                    _certificates += n._certificates;
                } catch (const std::exception& ex) {
                    std::cerr << "ec2: fleet pass failed: " << ex.what() << std::endl;
                }
            }
            const auto until = std::chrono::steady_clock::now() + _settings.fleet_interval;
            while (_driving.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < until) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
    }

    [[nodiscard]] auto handle_admin(const kythira::https::request& req,
                                    const kythira::https::request_context& ctx)
        -> kythira::https::response {
        const auto in = [&ctx](const std::vector<std::string>& allowed) {
            return ctx.client_verified &&
                   std::ranges::any_of(ctx.client_uri_sans, [&allowed](const std::string& uri) {
                       return std::ranges::find(allowed, uri) != allowed.end();
                   });
        };
        const bool admin = in(_settings.admin_clients);
        const bool helm = in(_settings.helm_clients);
        if (!admin && !helm) {
            return json_reply(
                403, R"({"Error":"AccessDenied","Message":"no listed client certificate"})",
                req.version());
        }
        const auto target = std::string_view(req.target());
        const auto path = target.substr(0, target.find('?'));
        const bool relay = path == e::k_helm_relay_path;
        if (!relay && path != e::k_admin_path) {
            return json_reply(404, R"({"Error":"NotFound","Message":"no such path"})",
                              req.version());
        }
        // Each list opens its own path only.
        if (relay ? !helm : !admin) {
            return json_reply(
                403,
                R"({"Error":"AccessDenied","Message":"this client certificate is not listed for this path"})",
                req.version());
        }
        if (req.method() != boost::beast::http::verb::post) {
            return json_reply(405, R"({"Error":"InvalidRequest","Message":"POST only"})",
                              req.version());
        }
        if (relay) {
            auto& servers = *_groups.at(e::group_kind::server);
            auto* catalog = _groups.at(e::group_kind::catalog).get();
            const e::helm_relay_context hc{
                ._propose = e::server_group_proposer(servers),
                ._read = e::server_group_reader(servers),
                ._signing_key = [catalog] { return e::signing_key_of(*catalog); },
                ._signer = _signer.get()};
            ++_relayed;
            auto a = e::accept_helm_relay(req.body(), hc);
            return json_reply(static_cast<unsigned>(a._status), std::move(a._body), req.version());
        }
        const e::admin_context ac{
            ._servers = _groups.at(e::group_kind::server).get(),
            ._catalog = _groups.at(e::group_kind::catalog).get(),
            ._signer = _signer.get(),
            ._now_ms = [] { return now_ms(); },
            ._client = admin_identity(ctx),
            ._add_storage_server =
                [this](const e::ak_master::StorageServer& s, e::volume_backend_kind backend) {
                    return add_storage_server(s, backend);
                },
            ._cell = _options._cell};
        auto a = e::serve_admin(ac, req.body());
        return json_reply(a._status, std::move(a._body), req.version());
    }

    [[nodiscard]] static auto now_ms() -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    /// The listed admin identity the caller's certificate carries, for the
    /// storage policy's audit.
    [[nodiscard]] auto admin_identity(const kythira::https::request_context& ctx) const
        -> std::string {
        for (const auto& uri : ctx.client_uri_sans) {
            if (std::ranges::find(_settings.admin_clients, uri) != _settings.admin_clients.end()) {
                return uri;
            }
        }
        return {};
    }

    [[nodiscard]] static auto json_reply(unsigned status, std::string body, unsigned version)
        -> kythira::https::response {
        kythira::https::response out{static_cast<boost::beast::http::status>(status), version};
        out.set(boost::beast::http::field::content_type, "application/json");
        out.body() = std::move(body);
        out.prepare_payload();
        return out;
    }

    auto drive() -> void {
        while (_driving.load(std::memory_order_acquire)) {
            try {
                (void)_raft->tick();
            } catch (const std::exception& ex) {
                std::cerr << "ec2: raft tick failed: " << ex.what() << std::endl;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }

    [[nodiscard]] auto forward(const std::string& leader, std::uint64_t group,
                               const std::vector<std::byte>& command)
        -> std::optional<e::forward::committed> {
        const auto url = _settings.peer_urls.find(leader);
        if (url == _settings.peer_urls.end() || _settings.forward_secret.empty()) {
            return std::nullopt;
        }
        auto body = e::forward::encode_proposal(group, command);
        const auto header = e::forward::sign(_settings.forward_secret, e::forward::k_propose_path,
                                             body, std::chrono::system_clock::now());
        const auto answer =
            _forward_client->request("POST", url->second, std::string(e::forward::k_propose_path),
                                     std::move(body), "application/octet-stream", "kythira-ec2",
                                     {{std::string(e::forward::k_header), header}});
        if (!answer || answer->first != 200U) {
            return std::nullopt;
        }
        return e::forward::decode_committed(answer->second);
    }

    /// One server's volume reports, on this member's master: the lease
    /// grants waiting for that server.
    [[nodiscard]] auto master_reports(std::uint64_t server,
                                      const std::vector<std::vector<std::byte>>& reports)
        -> std::vector<e::volume_lease_grant> {
        if (!_volume_host->on_reports(server, reports)) {
            return {};
        }
        return _volume_sink->take_grants(server);
    }

    /// A fleet node's volume reports, to the master wherever it runs.
    [[nodiscard]] auto send_volume_reports(std::uint64_t server,
                                           const std::vector<std::vector<std::byte>>& reports)
        -> std::optional<std::vector<e::volume_lease_grant>> {
        if (_groups.at(e::group_kind::volume)->leads()) {
            return master_reports(server, reports);
        }
        return e::decode_lease_grants(
            forward_volume_call(e::encode_volume_reports(server, reports)));
    }

    [[nodiscard]] auto master_add_storage_server(const e::ak_master::StorageServer& s,
                                                 e::volume_backend_kind backend)
        -> e::storage_server_answer {
        e::storage_server_answer a;
        if (backend == e::volume_backend_kind::khold) {
#if KYTHIRA_EC2_KHOLD
            if (_khold) {
                (void)_volume_host->with_khold([&](kythira::hosted_block_volume_backend::time now) {
                    a = _khold->add_server(s, now);
                });
                return a;
            }
#endif
            a._outcome = e::storage_server_outcome::refused;
            a._reason = "no volume class uses khold";
            return a;
        }
        (void)_volume_host->with_master([&](e::volume_master& m, e::ak_master::Time now) {
            const auto r = m.add_server(s, now);
            if (r) {
                a._outcome = e::storage_server_outcome::added;
            } else if (r.error()._kind == e::volume_master_failure_kind::refused) {
                a._outcome = e::storage_server_outcome::refused;
                a._reason = e::ak_master::to_string(r.error()._error);
            }
        });
        return a;
    }

    /// The admin call's AddStorageServer, to the controller wherever it
    /// runs.
    [[nodiscard]] auto add_storage_server(const e::ak_master::StorageServer& s,
                                          e::volume_backend_kind backend)
        -> e::storage_server_answer {
        if (_groups.at(e::group_kind::volume)->leads()) {
            return master_add_storage_server(s, backend);
        }
        return e::decode_storage_server_answer(
            forward_volume_call(e::encode_add_storage_server(s, backend)));
    }

    /// One backend call to the volume group's leader: its answer, or
    /// nothing when no other member is known to lead or none answered.
    [[nodiscard]] auto forward_volume_call(const std::vector<std::byte>& call)
        -> std::optional<std::vector<std::byte>> {
        auto& volume = *_groups.at(e::group_kind::volume);
        const auto leader = volume.leader();
        if (!leader || *leader == _settings.node_id || _settings.forward_secret.empty()) {
            return std::nullopt;
        }
        const auto url = _settings.peer_urls.find(kythira::host_node_id_text(*leader));
        if (url == _settings.peer_urls.end()) {
            return std::nullopt;
        }
        std::string body(reinterpret_cast<const char*>(call.data()),  // NOLINT
                         call.size());
        const auto header = e::forward::sign(_settings.forward_secret, e::k_volume_call_path, body,
                                             std::chrono::system_clock::now());
        _volume_calls_out.fetch_add(1, std::memory_order_relaxed);
        const auto answer =
            _forward_client->request("POST", url->second, std::string(e::k_volume_call_path),
                                     std::move(body), "application/octet-stream", "kythira-ec2",
                                     {{std::string(e::forward::k_header), header}});
        if (!answer || answer->first != 200U) {
            return std::nullopt;
        }
        const auto* p = reinterpret_cast<const std::byte*>(answer->second.data());  // NOLINT
        return std::vector<std::byte>(p, p + answer->second.size());
    }

    /// A backend call another member sent: served by the master here, or
    /// refused (503) when this member does not lead the volume group.
    [[nodiscard]] auto handle_volume_call(const kythira::https::request& req)
        -> kythira::https::response {
        if (req.method() != boost::beast::http::verb::post) {
            return plain(405, "POST only\n", req.version());
        }
        const auto header = req[std::string(e::forward::k_header)];
        if (!e::forward::verify(_settings.forward_secret, header, e::k_volume_call_path, req.body(),
                                std::chrono::system_clock::now())) {
            return plain(403, "bad forward signature\n", req.version());
        }
        if (!_groups.at(e::group_kind::volume)->leads()) {
            return plain(503, "not the volume group's leader\n", req.version());
        }
        _volume_calls_in.fetch_add(1, std::memory_order_relaxed);
        const auto& body = req.body();
        const auto call =
            std::span(reinterpret_cast<const std::byte*>(body.data()), body.size());  // NOLINT
        std::vector<std::byte> answer;
        const auto kind = e::volume_message_kind(call);
        if (!kind) {
            answer = e::serve_volume_call(_volume_host->backend(), call);
        } else {
            auto served = *kind == e::volume_call::reports
                              ? e::serve_volume_reports(
                                    [this](std::uint64_t server,
                                           const std::vector<std::vector<std::byte>>& reports) {
                                        return master_reports(server, reports);
                                    },
                                    call)
                              : e::serve_add_storage_server(
                                    [this](const e::ak_master::StorageServer& s,
                                           e::volume_backend_kind backend) {
                                        return master_add_storage_server(s, backend);
                                    },
                                    call);
            if (!served) {
                return plain(400, "bad volume message\n", req.version());
            }
            answer = std::move(*served);
        }
        kythira::https::response out{boost::beast::http::status::ok, req.version()};
        out.set(boost::beast::http::field::content_type, "application/octet-stream");
        out.body().assign(reinterpret_cast<const char*>(answer.data()),  // NOLINT
                          answer.size());
        out.prepare_payload();
        return out;
    }

    /// Follows the volume group's leadership and ticks its master.
    /// On the volume group's leader only, every k_sweep_interval: each
    /// sweep proposes, so one member runs it.
    auto sweep_records() -> void {
        const auto now = std::chrono::steady_clock::now();
        if (!_volumes || !_groups.at(e::group_kind::volume)->leads() || now < _next_sweep) {
            return;
        }
        _next_sweep = now + k_sweep_interval;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
        _volumes->purge(ms);
        _images->purge(ms);
    }

    [[nodiscard]] auto image_manifests() -> e::image_manifests* {
#if KYTHIRA_EC2_IMAGE_STORE
        return _image_manifests.get();
#else
        return nullptr;
#endif
    }

    auto volume_loop() -> void {
        while (_driving.load(std::memory_order_acquire)) {
            try {
                _volume_host->step();
                if (!_groups.at(e::group_kind::volume)->leads()) {
                    _volume_sink->clear_grants();
                }
            } catch (const std::exception& ex) {
                std::cerr << "ec2: volume master step failed: " << ex.what() << std::endl;
            }
            try {
                sweep_records();
            } catch (const std::exception& ex) {
                std::cerr << "ec2: volume record sweep failed: " << ex.what() << std::endl;
            }
            const auto until = std::chrono::steady_clock::now() + _settings.volume_interval;
            while (_driving.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < until) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
    }

    [[nodiscard]] auto handle(const kythira::https::request& req,
                              const kythira::https::request_context& ctx)
        -> kythira::https::response {
        if (req.target() == e::forward::k_propose_path) {
            return handle_forward(req);
        }
        if (req.target() == e::k_volume_call_path) {
            return handle_volume_call(req);
        }
        e::ec2_region_stack* stack = nullptr;
        {
            const std::scoped_lock lock(_stack_mutex);
            stack = _stack.get();
        }
        if (stack == nullptr) {
            return plain(503, "starting\n", req.version());
        }
        return (*stack)(req, ctx);
    }

    [[nodiscard]] auto handle_forward(const kythira::https::request& req)
        -> kythira::https::response {
        if (req.method() != boost::beast::http::verb::post) {
            return plain(405, "POST only\n", req.version());
        }
        const auto header = req[std::string(e::forward::k_header)];
        if (!e::forward::verify(_settings.forward_secret, header, e::forward::k_propose_path,
                                req.body(), std::chrono::system_clock::now())) {
            return plain(403, "bad forward signature\n", req.version());
        }
        const auto p = e::forward::decode_proposal(req.body());
        if (!p) {
            return plain(400, "bad proposal\n", req.version());
        }
        const auto kind = e::kind_of_group(p->_group);
        const auto it = _groups.find(kind);
        if (it == _groups.end() || e::data_group_id(kind) != p->_group) {
            return plain(404, "no such group\n", req.version());
        }
        auto done = it->second->propose_forwarded(p->_command);
        if (!done) {
            return plain(503, "not committed here\n", req.version());
        }
        kythira::https::response out{boost::beast::http::status::ok, req.version()};
        out.set(boost::beast::http::field::content_type, "application/octet-stream");
        out.body() = e::forward::encode_committed(*done);
        out.prepare_payload();
        return out;
    }

    [[nodiscard]] static auto plain(unsigned status, std::string body, unsigned version)
        -> kythira::https::response {
        kythira::https::response out{static_cast<boost::beast::http::status>(status), version};
        out.set(boost::beast::http::field::content_type, "text/plain");
        out.body() = std::move(body);
        out.prepare_payload();
        return out;
    }

    e::ec2_node_options _options;
    data_settings _settings;
    std::vector<kythira::aws_auth::static_key> _keys;
    e::instance_type_catalog _types = e::instance_type_catalog::defaults();
    sn::group_space _space = sn::group_space::standalone(sn::module_numbers::ec2);
    std::map<std::uint64_t, e::group_kind> _kinds;
    std::unique_ptr<raft_host> _raft;
    bool _raft_running = false;
    std::atomic<bool> _driving{false};
    std::thread _driver;
    std::unique_ptr<kythira::mtls::client> _forward_client;
    std::map<e::group_kind, std::unique_ptr<group_type>> _groups;
    std::unique_ptr<e::replicated_network_store> _network_store;
    std::unique_ptr<e::replicated_key_pair_store> _key_pair_store;
    std::unique_ptr<e::replicated_settings_store> _settings_store;
    std::mutex _stack_mutex;
    std::unique_ptr<e::ec2_region_stack> _stack;
    std::unique_ptr<kythira::https::server> _server;
    std::uint16_t _api_port = 0;
    std::atomic<bool> _started{false};

    std::unique_ptr<e::signer> _signer;
    std::unique_ptr<raft::testing::certificate_authority> _storage_ca;
    std::unique_ptr<e::server_group_backend> _fleet_backend;
    std::unique_ptr<e::volume_link_backend> _link_backend;
    std::unique_ptr<e::link_listener> _link;
    std::unique_ptr<kythira::https::server> _admin;
    std::thread _fleet;
    std::atomic<std::uint64_t> _signed{0};
    std::atomic<std::uint64_t> _certificates{0};
    std::atomic<std::uint64_t> _relayed{0};

    // The volume group (task 12a-3b).
    std::unique_ptr<e::replicated_volume_record_store> _volume_records;
    std::unique_ptr<e::link_volume_sink> _volume_sink;
#if KYTHIRA_EC2_KHOLD
    std::unique_ptr<ec2_khold> _khold;  // before the host, which points at it
#endif
    std::unique_ptr<e::volume_host> _volume_host;
    std::unique_ptr<e::forwarded_volume_backend> _volume_remote;
    std::unique_ptr<e::leader_volume_backend> _volume_backend;
    std::unique_ptr<kythira::service_node::kms_https_endpoint> _kms;
    std::unique_ptr<e::kythira_kms_client> _kms_client;
    std::unique_ptr<e::lineage_keys> _lineage_keys;
    std::unique_ptr<e::volume_service> _volumes;

    // Snapshots and images (task 12).
    static constexpr auto k_sweep_interval = std::chrono::seconds(30);
    std::unique_ptr<e::replicated_image_store> _image_records;
#if KYTHIRA_EC2_IMAGE_STORE
    std::unique_ptr<e::store_image_manifests> _image_manifests;
#endif
    std::unique_ptr<e::snapshot_service> _snapshots;
    std::unique_ptr<e::image_service> _images;
    std::chrono::steady_clock::time_point _next_sweep{};
    std::thread _volume_loop;
    std::atomic<std::uint64_t> _volume_calls_out{0};
    std::atomic<std::uint64_t> _volume_calls_in{0};
};

/// Compiled once, in ec2_module_kythira_node.cpp: main.cpp and
/// ec2_module_test use the module on kythira_node's host without
/// instantiating it (with the multi_raft host under it) again, which is
/// what made each of them one of the build's largest translation units
/// (.kiro/specs/heavy-translation-unit-split/).
extern template class ec2_module<service_node::kythira_node_host>;

}  // namespace kythira::ec2_node
