// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file metal_module.hpp
/// @brief The metal module, number 13 (.kiro/specs/metal-host-lifecycle/
///        task 4b, Requirements 1.5, 2.1, 5.1 and 16.3), in kythira_node and
///        as metal_node.
///
/// The host registry is one Raft group on the node's multi-raft host
/// (metal_raft.hpp). The admin API (metal_api.hpp) is served on the
/// module's own HTTPS listener; a member that does not lead answers 307
/// with the leader's API URL (in `Location` and as `LeaderEndpoint`), which
/// the kythira-metal CLI follows, signing again for the leader. The
/// leader runs the workflow engine, and, on a node with the boot role, the
/// boot-node step agent for the hosts assigned to this node.
///
/// **A boot node apart** (task 5b-2, Requirements 4.5 and 15.2). A node
/// whose roles are `boot` alone holds no registry: it dials the data
/// members' boot uplink (boot_uplink_wire.hpp) over mutual TLS, takes its
/// snapshot from there (sealed to disk as its last copy, Requirement
/// 14.5), serves the boot surface on the LAN from it, and runs its boot
/// agent's power steps over the same uplink. A data member serves the
/// uplink on its own mutual-TLS listener when `KYTHIRA_METAL_UPLINK_PORT`
/// is set; a member that does not lead answers 307 naming the leader's
/// uplink (`UplinkEndpoint`), which the boot node follows.
///
/// **The gateway and front end apart** (task 14, Requirement 15.3). A node
/// with those two roles and no data role holds no registry either: its
/// admin API proposes and reads over the same uplink (registry_link.hpp),
/// which a data member answers only for a front end whose certificate key
/// it lists in `KYTHIRA_METAL_FRONT_END_KEYS`. Every such front end serves
/// the API itself; only a member beside data redirects to the leader.
///
/// Settings (`KYTHIRA_METAL_*`; the node's `KYTHIRA_NODE_*` give the id,
/// the members, TLS and the data directory):
///   KYTHIRA_METAL_ROLES             gateway,front_end,data,boot   [all]
///   KYTHIRA_METAL_API_BIND / _PORT  the admin API listener [0.0.0.0:8470]
///   KYTHIRA_METAL_TLS_CERT / _KEY   its certificate        [the node's]
///   KYTHIRA_METAL_STATIC_KEYS_FILE  access keys (static_keys_file.hpp) (required)
///   KYTHIRA_METAL_PARTITION         [aws]
///   KYTHIRA_METAL_REGION            [us-east-1]
///   KYTHIRA_METAL_PEER_URLS         id=scheme://host:port of each member's API,
///                                   for the redirect [each member's Raft host,
///                                   this node's API port]
///   KYTHIRA_METAL_VOTERS            the ids that vote when the registry is
///                                   first made [every KYTHIRA_NODE_PEERS id].
///                                   A data member not named waits as a
///                                   learner until AddRegistryMember adds it
///                                   (task 14a: an AZ's own members joining a
///                                   registry its seed runs).
///   KYTHIRA_METAL_BMC_KMS_KEY       the KMS key BMC credentials are sealed with,
///                                   through the co-located KMS module [none:
///                                   credentials are refused]
///   KYTHIRA_METAL_BMC_UNSEAL_ARN    boot: the IAM principal the boot node
///                                   unseals BMC credentials as, through
///                                   the co-located KMS module (its key
///                                   policy must grant it Decrypt) [none:
///                                   Redfish and IPMI steps fail saying so]
///   KYTHIRA_METAL_IPMITOOL          boot: the ipmitool binary
///                                   [/usr/bin/ipmitool]
///   KYTHIRA_METAL_BOOT_NODE_ID      this node's boot node id     [the node id]
///   KYTHIRA_METAL_SIMULATED_HOSTS   1: simulated hosts and the `simulated`
///                                   driver, in process (simulated_hosts.hpp);
///                                   on a data member without the boot role
///                                   the hosts' side alone, on a boot node
///                                   apart the driver alone [0]
///   KYTHIRA_METAL_SIMULATED_RENEW_MS with a host CA key, each simulated
///                                   host renews its certificate this often
///                                   (task 14a-2) [0: never]
///   KYTHIRA_METAL_SERVICE_ENDPOINTS service=https://host:port of each owning
///                                   service's metal link (ec2, khold,
///                                   s3_storage; service_link.hpp), dialled
///                                   with the node's certificate and CA. A
///                                   service with none is simulated when
///                                   simulated hosts are on, else its joins
///                                   and drains wait                [none]
///   KYTHIRA_METAL_HELM_RELAY        https://host:port of the EC2 module's helm
///                                   relay (task 16c, helm_driver.hpp),
///                                   dialled with the node's certificate
///                                   and CA: the `helm` power driver on boot
///                                   nodes, and on the leader the drive
///                                   sanitizer, each antikythera host's
///                                   helm report, read once a minute, and
///                                   the records helm boots from (its
///                                   service VM layout and hull image).
///                                   [none: helm steps fail saying so,
///                                   sanitize steps wait]
///   KYTHIRA_METAL_WORKFLOW_INTERVAL_MS  the leader's pass interval [1000]
///   KYTHIRA_METAL_STEP_DEADLINE_MS  a step's deadline            [1800000]
///   KYTHIRA_METAL_PROPOSE_TIMEOUT_MS    how long a proposal waits [5000]
///   KYTHIRA_METAL_UPLINK_BIND / _PORT   data: the boot uplink's mutual-TLS
///                                   listener [0.0.0.0; off unless a port]
///   KYTHIRA_METAL_UPLINK_TLS_CERT / _KEY / _CA  the uplink's identity, and
///                                   the CA the other side chains to [the
///                                   node's]
///   KYTHIRA_METAL_PEER_UPLINK_URLS  id=https://host:port of each member's
///                                   uplink, for the redirect [each member's
///                                   Raft host, this node's uplink port]
///   KYTHIRA_METAL_UPLINK_URLS       apart from data: the data members'
///                                   uplinks, tried in turn (required apart)
///   KYTHIRA_METAL_FRONT_END_KEYS    data: the SHA-256 (hex) of each front
///                                   end apart's certificate public key, the
///                                   callers the registry link answers [none]
///   KYTHIRA_METAL_BOOT_BIND / _PORT the boot surface on the LAN
///                                   [0.0.0.0:8471 apart; off beside data
///                                   unless a port]
///   KYTHIRA_METAL_BOOT_CACHE_KEY_FILE  32 bytes (raw, or 64 hex digits)
///                                   that seal the last copy, kept as
///                                   boot-snapshot.sealed in the data
///                                   directory [none: no last copy]
///   KYTHIRA_METAL_IMAGE_DIR         images as <sha256>.efi [<data>/images]
///   KYTHIRA_METAL_IMAGE_S3_ENDPOINT S3 (https://host:port, path-style) the
///                                   boot node fetches images from into
///                                   the image directory, kept once their
///                                   digest matches [none: the directory
///                                   alone]
///   KYTHIRA_METAL_IMAGE_S3_REGION   its SigV4 region [us-east-1]
///   KYTHIRA_METAL_IMAGE_S3_KEY_FILE "<access key id> <secret>" of the boot
///                                   node's S3 identity (required with S3)
///   KYTHIRA_METAL_IMAGE_S3_CA       the CA S3's certificate chains to [the
///                                   node's]
///   KYTHIRA_METAL_IMAGE_S3_MAX_BYTES  the largest image fetched [1 GiB]
///   KYTHIRA_METAL_IPXE_BINARY       the iPXE binary UEFI HTTP Boot fetches
///                                   [none]
///   KYTHIRA_METAL_DISCOVERY_IMAGE   the image unknown, registered and
///                                   discovered machines boot: its SHA-256
///                                   (64 hex digits, <digest>.efi in the
///                                   image directory), then optionally a
///                                   space and its S3 <bucket>/<key>
///                                   [none: they are told to exit]
///   KYTHIRA_METAL_WIPE_IMAGE        the image wiping hosts boot, the same
///                                   way [the discovery image, whose init
///                                   also wipes]
///   KYTHIRA_METAL_BOOT_REFRESH_MS   how often a boot node takes its
///                                   snapshot [2000]
///   KYTHIRA_METAL_DNSMASQ           the dnsmasq binary the boot node runs
///                                   for proxyDHCP and TFTP, with
///                                   <data>/dnsmasq.conf and <data>/tftp
///                                   (run as root, dnsmasq serves TFTP as
///                                   its own user, so <data>'s parents
///                                   must let it through) [none: no dnsmasq]
///   KYTHIRA_METAL_DNSMASQ_SUBNET    the LAN's IPv4 network address
///                                   (required with dnsmasq)
///   KYTHIRA_METAL_DNSMASQ_INTERFACE the LAN interface [every interface]
/// and the Raft tuning module_tuning() maps under KYTHIRA_METAL_ in
/// kythira_node (the bare KYTHIRA_* names in metal_node).
///
/// Data directory: the node's metal/ in kythira_node, the node's own in
/// metal_node; the group's Raft log and snapshots are in raft/<group id>/.

#include "bmc_https.hpp"

#include <kythira/metal/bmc_drivers.hpp>
#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/boot_uplink_wire.hpp>
#include <kythira/metal/registry_link.hpp>
#include <kythira/metal/dnsmasq_child.hpp>
#include <kythira/metal/helm_driver.hpp>
#if defined(KYTHIRA_METAL_HAS_HOST_CA) && KYTHIRA_METAL_HAS_HOST_CA
#include <kythira/metal/enrollment_service.hpp>
#endif
#include <kythira/metal/metal_actions.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/metal_raft.hpp>
#include <kythira/metal/metal_roles.hpp>
#include <kythira/metal/s3_image_fetch.hpp>
#include <kythira/metal/service_link.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/host_node_id.hpp>
#include <raft/module_interfaces.hpp>
#include <raft/module_registry.hpp>
#include <raft/mtls_https_client.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/node_core.hpp>
#include <raft/service_module.hpp>
#include <raft/static_key_authorizer.hpp>
#include <raft/static_keys_file.hpp>

#include <boost/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <tuple>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::metal_node {

namespace sn = kythira::service_node;
namespace m = kythira::metal;

/// The module's settings.
struct metal_settings {
    m::role_set roles = m::all_metal_roles();
    kythira::host_node_id node_id{};
    std::vector<kythira::host_node_id> voters;
    /// This data member is not one of `voters`: it joins the registry as a
    /// learner once the leader adds it.
    bool joining = false;
    std::filesystem::path data_dir;
    std::string api_bind = "0.0.0.0";
    std::uint16_t api_port = 8470;
    std::string tls_cert;
    std::string tls_key;
    std::string tls_ca;
    /// The CA that issues host certificates, which signed self-check
    /// reports are verified against (task 9b); none refuses them.
    std::string host_ca;
    /// That CA's private key (PEM file), and its issuers up to the root
    /// when it is an intermediate (task 8b): with a key the data layer
    /// serves enrollment, issuing host certificates itself; without one it
    /// refuses enrollment.
    std::string host_ca_key;
    std::string host_ca_chain;
    /// The certificate of the CA that key belongs to (PEM file) [host_ca].
    /// Set it during a CA cut-over (task 14a-2), when `host_ca` is a
    /// bundle of the old CA and the region's own.
    std::string host_ca_cert;
    /// How often each simulated host renews (task 14a-2); 0 never.
    std::chrono::milliseconds simulated_renew{0};
    bool plaintext = false;
    /// Each owning service's metal link (task 11).
    std::map<m::owning_service, std::string> service_endpoints;
    /// The EC2 module's helm relay (task 16c).
    std::string helm_relay;
    std::string static_keys_file;
    std::string partition = "aws";
    std::string region = "us-east-1";
    /// Each member's API URL, by node id text.
    std::map<std::string, std::string> peer_urls;
    std::string bmc_kms_key;
    /// The principal the boot node unseals BMC logins as (task 10d).
    std::string bmc_unseal_arn;
    std::string ipmitool = "/usr/bin/ipmitool";
    std::string boot_node_id;
    bool simulated = false;
    std::chrono::milliseconds workflow_interval{1000};
    std::chrono::milliseconds step_deadline{std::int64_t{30} * 60 * 1000};
    std::chrono::milliseconds propose_timeout{5000};
    m::metal_raft_timing timing;
    kythira::log_level log_level = kythira::log_level::info;
    /// The boot uplink (task 5b-2): served by data members when a port is
    /// set; dialled by a boot node apart.
    std::string uplink_bind = "0.0.0.0";
    std::optional<std::uint16_t> uplink_port;
    std::string uplink_cert;
    std::string uplink_key;
    std::string uplink_ca;
    std::map<std::string, std::string> peer_uplink_urls;
    std::vector<std::string> uplink_urls;
    /// The front ends apart from data (task 14), by their certificates'
    /// public keys' SHA-256: the only callers the registry link answers.
    std::vector<m::bytes> front_end_keys;
    /// The boot surface on the LAN.
    std::string boot_bind = "0.0.0.0";
    std::optional<std::uint16_t> boot_port;
    std::string boot_cache_key_file;
    std::filesystem::path image_dir;
    std::string ipxe_binary;
    std::optional<m::boot_image_ref> discovery_image;
    std::optional<m::boot_image_ref> wipe_image;
    std::chrono::milliseconds boot_refresh{2000};
    /// The boot node's dnsmasq; no binary, none.
    m::dnsmasq_child::settings dnsmasq;
    /// Where images come from on a miss; no endpoint, the directory alone.
    m::s3_image_source image_s3;
    std::string image_s3_ca;
    std::uint64_t image_s3_max_bytes = std::uint64_t{1} << 30U;

    [[nodiscard]] auto has(m::role r) const -> bool { return roles.has(r); }
    /// A boot node with no registry of its own.
    [[nodiscard]] auto apart() const -> bool { return has(m::boot_role) && !has(m::data_role); }
    /// No registry here: the boot layer, the API layers or both reach the
    /// data members' over the uplink (tasks 5b-2 and 14).
    [[nodiscard]] auto without_data() const -> bool { return !has(m::data_role); }
};

namespace module_detail {

/// The account of an IAM ARN `arn:<partition>:iam::<12 digits>:<resource>`,
/// or nothing when it is not one.
[[nodiscard]] inline auto unseal_account(std::string_view arn) -> std::optional<std::string> {
    std::vector<std::string_view> parts;
    std::size_t at = 0;
    for (int i = 0; i < 5; ++i) {
        const auto colon = arn.find(':', at);
        if (colon == std::string_view::npos) {
            return std::nullopt;
        }
        parts.push_back(arn.substr(at, colon - at));
        at = colon + 1;
    }
    const auto account = parts[4];
    if (parts[0] != "arn" || parts[1].empty() || parts[2] != "iam" || !parts[3].empty() ||
        account.size() != 12 || account.find_first_not_of("0123456789") != std::string::npos ||
        at >= arn.size()) {
        return std::nullopt;
    }
    return std::string(account);
}

[[nodiscard]] inline auto split_list(const std::string& text) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::string tok;
    for (const char c : text + ',') {
        if (c == ',') {
            if (!tok.empty()) {
                out.push_back(tok);
            }
            tok.clear();
        } else if (c != ' ') {
            tok += c;
        }
    }
    return out;
}

[[nodiscard]] inline auto millis(const std::string& name, const std::string& text,
                                 std::int64_t min_value) -> std::chrono::milliseconds {
    std::int64_t n = 0;
    try {
        std::size_t used = 0;
        n = std::stoll(text, &used);
        if (used != text.size()) {
            n = min_value - 1;
        }
    } catch (const std::exception&) {
        n = min_value - 1;
    }
    if (n < min_value) {
        throw std::invalid_argument(name + ": expected milliseconds of at least " +
                                    std::to_string(min_value) + ", got '" + text + "'");
    }
    return std::chrono::milliseconds(n);
}

[[nodiscard]] inline auto read_file(const std::string& path, std::string_view what) -> std::string {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::invalid_argument(std::string(what) + ": cannot read " + path);
    }
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

[[nodiscard]] inline auto port(const std::string& name, const std::string& text) -> std::uint16_t {
    const auto p = sn::node_detail::parse_port(text);
    if (!p) {
        throw std::invalid_argument(name + ": not a port: '" + text + "'");
    }
    return *p;
}

/// `id=url` pairs of a comma list.
[[nodiscard]] inline auto id_urls(const std::string& name, const std::string& text)
    -> std::map<std::string, std::string> {
    std::map<std::string, std::string> out;
    for (const auto& item : split_list(text)) {
        const auto eq = item.find('=');
        if (eq == std::string::npos || eq == 0 || eq + 1 == item.size()) {
            throw std::invalid_argument(name + ": expected id=url, got '" + item + "'");
        }
        out[item.substr(0, eq)] = item.substr(eq + 1);
    }
    return out;
}

/// The last-copy key: 32 raw bytes, or 64 hex digits and an optional
/// newline.
[[nodiscard]] inline auto cache_key(const std::string& path) -> m::bytes {
    auto text = read_file(path, "KYTHIRA_METAL_BOOT_CACHE_KEY_FILE");
    if (text.size() == 32) {
        return {text.begin(), text.end()};
    }
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) {
        text.pop_back();
    }
    auto key = text.size() == 64 ? m::api_detail::unhex(text) : std::nullopt;
    if (!key) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_BOOT_CACHE_KEY_FILE: expected 32 bytes or 64 hex digits");
    }
    return std::move(*key);
}

/// A positive whole number.
[[nodiscard]] inline auto count(const std::string& name, const std::string& text) -> std::uint64_t {
    std::uint64_t n = 0;
    std::size_t used = 0;
    try {
        n = std::stoull(text, &used);
    } catch (const std::exception&) {
        used = 0;
    }
    if (used == 0 || used != text.size() || n == 0 || text.front() == '-') {
        throw std::invalid_argument(name + ": expected a positive number, got '" + text + "'");
    }
    return n;
}

/// The boot node's S3 identity: "<access key id> <secret>" (any
/// whitespace between, a trailing newline allowed).
inline auto s3_key_file(const std::string& path, m::s3_image_source& into) -> void {
    if (path.empty()) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_IMAGE_S3_KEY_FILE is required: the boot node signs its S3 requests");
    }
    std::istringstream in(read_file(path, "KYTHIRA_METAL_IMAGE_S3_KEY_FILE"));
    std::string extra;
    if (!(in >> into.access_key_id >> into.secret_access_key) || (in >> extra)) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_IMAGE_S3_KEY_FILE: expected \"<access key id> <secret>\"");
    }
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

}  // namespace module_detail

/// The settings from the node's variables (`raw`) and the module's
/// (`env`, which module_tuning() has mapped in kythira_node).
/// @param data_subdir the module's directory under the node's ("" for
///        metal_node).
/// @throws std::invalid_argument naming the variable that is wrong.
[[nodiscard]] inline auto settings_from_env(const sn::env_lookup& raw, const sn::env_lookup& env,
                                            const std::string& data_subdir) -> metal_settings {
    namespace md = module_detail;
    auto parsed = sn::node_config_from_env(raw);
    if (const auto* refused = std::get_if<std::string>(&parsed)) {
        throw std::invalid_argument(*refused);
    }
    const auto& node = std::get<sn::node_config>(parsed);
    const auto get = [&env](const char* name) { return env(name).value_or(""); };
    metal_settings s;
    if (auto v = env(std::string(m::metal_roles_variable))) {
        s.roles = m::parse_metal_roles(*v);
    }
    auto id = kythira::parse_host_node_id(node.node_id);
    if (!id) {
        throw std::invalid_argument("KYTHIRA_NODE_ID: " + id.error());
    }
    s.node_id = *id;
    s.data_dir = data_subdir.empty() ? node.data_dir : node.data_dir / data_subdir;
    s.plaintext = node.insecure_plaintext;
    s.api_bind = env("KYTHIRA_METAL_API_BIND").value_or(s.api_bind);
    if (auto v = env("KYTHIRA_METAL_API_PORT")) {
        s.api_port = md::port("KYTHIRA_METAL_API_PORT", *v);
    }
    s.uplink_bind = env("KYTHIRA_METAL_UPLINK_BIND").value_or(s.uplink_bind);
    if (auto v = env("KYTHIRA_METAL_UPLINK_PORT")) {
        s.uplink_port = md::port("KYTHIRA_METAL_UPLINK_PORT", *v);
    }
    s.uplink_cert = env("KYTHIRA_METAL_UPLINK_TLS_CERT").value_or(node.tls_cert);
    s.uplink_key = env("KYTHIRA_METAL_UPLINK_TLS_KEY").value_or(node.tls_key);
    s.uplink_ca = env("KYTHIRA_METAL_UPLINK_TLS_CA").value_or(node.tls_ca);
    s.uplink_urls = md::split_list(get("KYTHIRA_METAL_UPLINK_URLS"));
    for (const auto& item : md::split_list(get("KYTHIRA_METAL_FRONT_END_KEYS"))) {
        auto key = item.size() == 64 ? m::api_detail::unhex(item) : std::nullopt;
        if (!key) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_FRONT_END_KEYS: each is 64 hex digits, the SHA-256 of a front "
                "end's certificate public key");
        }
        s.front_end_keys.push_back(std::move(*key));
    }
    s.boot_bind = env("KYTHIRA_METAL_BOOT_BIND").value_or(s.boot_bind);
    if (auto v = env("KYTHIRA_METAL_BOOT_PORT")) {
        s.boot_port = md::port("KYTHIRA_METAL_BOOT_PORT", *v);
    }
    s.boot_cache_key_file = get("KYTHIRA_METAL_BOOT_CACHE_KEY_FILE");
    s.image_dir = env("KYTHIRA_METAL_IMAGE_DIR")
                      .transform([](const std::string& d) { return std::filesystem::path(d); })
                      .value_or(s.data_dir / "images");
    s.ipxe_binary = get("KYTHIRA_METAL_IPXE_BINARY");
    for (const auto& [var, name, out] :
         {std::tuple{"KYTHIRA_METAL_DISCOVERY_IMAGE", "discovery", &s.discovery_image},
          std::tuple{"KYTHIRA_METAL_WIPE_IMAGE", "wipe", &s.wipe_image}}) {
        if (auto v = env(var); v && !v->empty()) {
            auto ref = m::parse_boot_image_setting(name, *v);
            if (!ref.ok()) {
                throw std::invalid_argument(std::string(var) + ": " + ref.error());
            }
            *out = std::move(ref).value();
        }
    }
    if (!s.wipe_image && s.discovery_image) {
        s.wipe_image = s.discovery_image;
        s.wipe_image->name = "wipe";
    }
    if (auto v = env("KYTHIRA_METAL_BOOT_REFRESH_MS")) {
        s.boot_refresh = md::millis("KYTHIRA_METAL_BOOT_REFRESH_MS", *v, 100);
    }
    s.image_s3.endpoint = get("KYTHIRA_METAL_IMAGE_S3_ENDPOINT");
    s.image_s3.region = env("KYTHIRA_METAL_IMAGE_S3_REGION").value_or(s.image_s3.region);
    s.image_s3_ca = env("KYTHIRA_METAL_IMAGE_S3_CA").value_or(node.tls_ca);
    if (auto v = env("KYTHIRA_METAL_IMAGE_S3_MAX_BYTES")) {
        s.image_s3_max_bytes = md::count("KYTHIRA_METAL_IMAGE_S3_MAX_BYTES", *v);
    }
    if (!s.image_s3.endpoint.empty()) {
        md::s3_key_file(get("KYTHIRA_METAL_IMAGE_S3_KEY_FILE"), s.image_s3);
    }
    s.dnsmasq.binary = get("KYTHIRA_METAL_DNSMASQ");
    s.dnsmasq.lan.proxy_subnet = get("KYTHIRA_METAL_DNSMASQ_SUBNET");
    s.dnsmasq.lan.interface = get("KYTHIRA_METAL_DNSMASQ_INTERFACE");
    s.dnsmasq.lan.tftp_root = (s.data_dir / "tftp").string();
    s.dnsmasq.conf_file = s.data_dir / "dnsmasq.conf";
    s.dnsmasq.ipxe_binary = s.ipxe_binary;
    if (!s.plaintext) {
        s.tls_cert = env("KYTHIRA_METAL_TLS_CERT").value_or(node.tls_cert);
        s.tls_key = env("KYTHIRA_METAL_TLS_KEY").value_or(node.tls_key);
    }
    s.static_keys_file = get("KYTHIRA_METAL_STATIC_KEYS_FILE");
    s.partition = env("KYTHIRA_METAL_PARTITION").value_or(s.partition);
    s.region = env("KYTHIRA_METAL_REGION").value_or(s.region);
    s.bmc_kms_key = get("KYTHIRA_METAL_BMC_KMS_KEY");
    s.bmc_unseal_arn = get("KYTHIRA_METAL_BMC_UNSEAL_ARN");
    if (!s.bmc_unseal_arn.empty() && !md::unseal_account(s.bmc_unseal_arn)) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_BMC_UNSEAL_ARN: expected arn:<partition>:iam::<account>:<resource>");
    }
    s.ipmitool = env("KYTHIRA_METAL_IPMITOOL").value_or(s.ipmitool);
    s.boot_node_id = env("KYTHIRA_METAL_BOOT_NODE_ID").value_or(node.node_id);
    s.tls_ca = node.tls_ca;
    s.host_ca = env("KYTHIRA_METAL_HOST_CA").value_or(node.tls_ca);
    s.host_ca_key = get("KYTHIRA_METAL_HOST_CA_KEY");
    s.host_ca_chain = get("KYTHIRA_METAL_HOST_CA_CHAIN");
    s.host_ca_cert = get("KYTHIRA_METAL_HOST_CA_CERT");
    if (!s.host_ca_chain.empty() && s.host_ca_key.empty()) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_HOST_CA_CHAIN: set only with KYTHIRA_METAL_HOST_CA_KEY");
    }
    if (!s.host_ca_cert.empty() && s.host_ca_key.empty()) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_HOST_CA_CERT: set only with KYTHIRA_METAL_HOST_CA_KEY");
    }
    if (auto v = env("KYTHIRA_METAL_SIMULATED_RENEW_MS")) {
        s.simulated_renew = md::millis("KYTHIRA_METAL_SIMULATED_RENEW_MS", *v, 0);
    }
#if !defined(KYTHIRA_METAL_HAS_HOST_CA) || !KYTHIRA_METAL_HAS_HOST_CA
    if (!s.host_ca_key.empty()) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_HOST_CA_KEY: this build has no certificate authority to serve "
            "enrollment with");
    }
#endif
    for (const auto& item : md::split_list(get("KYTHIRA_METAL_SERVICE_ENDPOINTS"))) {
        const auto eq = item.find('=');
        const auto which =
            eq == std::string::npos ? std::nullopt : m::parse_owning_service(item.substr(0, eq));
        if (!which || eq + 1 == item.size()) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_SERVICE_ENDPOINTS: expected ec2|khold|s3_storage=url, got '" + item +
                "'");
        }
        s.service_endpoints[*which] = item.substr(eq + 1);
    }
    s.helm_relay = get("KYTHIRA_METAL_HELM_RELAY");
    if (auto v = env("KYTHIRA_METAL_SIMULATED_HOSTS")) {
        if (*v != "0" && *v != "1") {
            throw std::invalid_argument("KYTHIRA_METAL_SIMULATED_HOSTS: expected 0 or 1");
        }
        s.simulated = *v == "1";
    }
    if (auto v = env("KYTHIRA_METAL_WORKFLOW_INTERVAL_MS")) {
        s.workflow_interval = md::millis("KYTHIRA_METAL_WORKFLOW_INTERVAL_MS", *v, 10);
    }
    if (auto v = env("KYTHIRA_METAL_STEP_DEADLINE_MS")) {
        s.step_deadline = md::millis("KYTHIRA_METAL_STEP_DEADLINE_MS", *v, 1000);
    }
    if (auto v = env("KYTHIRA_METAL_PROPOSE_TIMEOUT_MS")) {
        s.propose_timeout = md::millis("KYTHIRA_METAL_PROPOSE_TIMEOUT_MS", *v, 100);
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

    // The members: every node of KYTHIRA_NODE_PEERS votes; alone, this one.
    const auto urls = md::id_urls("KYTHIRA_METAL_PEER_URLS", get("KYTHIRA_METAL_PEER_URLS"));
    const auto uplinks =
        md::id_urls("KYTHIRA_METAL_PEER_UPLINK_URLS", get("KYTHIRA_METAL_PEER_UPLINK_URLS"));
    const std::string scheme = s.plaintext ? "http://" : "https://";
    for (const auto& p : node.peers) {
        auto pid = kythira::parse_host_peer_node_id(p.id);
        if (!pid) {
            throw std::invalid_argument("KYTHIRA_NODE_PEERS: " + pid.error());
        }
        s.voters.push_back(*pid);
        const auto url = urls.find(p.id);
        const bool v6 = p.host.find(':') != std::string::npos;
        const auto host = v6 ? "[" + p.host + "]" : p.host;
        s.peer_urls[p.id] =
            url != urls.end() ? url->second : scheme + host + ":" + std::to_string(s.api_port);
        if (const auto up = uplinks.find(p.id); up != uplinks.end()) {
            s.peer_uplink_urls[p.id] = up->second;
        } else if (s.uplink_port) {
            s.peer_uplink_urls[p.id] = "https://" + host + ":" + std::to_string(*s.uplink_port);
        }
    }
    if (const auto named = md::split_list(get("KYTHIRA_METAL_VOTERS")); !named.empty()) {
        std::vector<kythira::host_node_id> voters;
        for (const auto& text : named) {
            auto id = kythira::parse_host_peer_node_id(text);
            if (!id) {
                throw std::invalid_argument("KYTHIRA_METAL_VOTERS: " + id.error());
            }
            if (std::ranges::find(s.voters, *id) == s.voters.end() && *id != s.node_id) {
                throw std::invalid_argument("KYTHIRA_METAL_VOTERS: " + text +
                                            " is not in KYTHIRA_NODE_PEERS, so no member could "
                                            "reach it");
            }
            voters.push_back(std::move(*id));
        }
        s.joining = std::ranges::find(voters, s.node_id) == voters.end();
        s.voters = std::move(voters);
    }
    if (s.voters.empty()) {
        s.voters.push_back(s.node_id);
    }

    // The boot layer (task 5b-2) and the gateway with the front end (task
    // 14) each run apart from data, alone or together.
    if (s.without_data() && !s.has(m::boot_role) && !s.has(m::gateway_role)) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_ROLES: a node without data runs the boot layer, the gateway and front "
            "end, or both");
    }
    const bool uplink_tls = !s.uplink_cert.empty() && !s.uplink_key.empty() && !s.uplink_ca.empty();
    if (s.without_data()) {
        if (s.uplink_urls.empty()) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_UPLINK_URLS is required: a node apart from data reaches the "
                "registry through the data members' uplink");
        }
        if (!uplink_tls) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_UPLINK_TLS_CERT, _KEY and _CA (or the node's) are required: the "
                "uplink is mutual TLS, and the data layer knows its callers by their keys");
        }
    }
    if (s.apart() && !s.boot_port) {
        s.boot_port = 8471;
    }
    if (!s.front_end_keys.empty() && !s.uplink_port) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_FRONT_END_KEYS: front ends reach the registry over the uplink, so a "
            "data member that lists them serves one (KYTHIRA_METAL_UPLINK_PORT)");
    }
    if (s.uplink_port && !s.has(m::data_role)) {
        throw std::invalid_argument("KYTHIRA_METAL_UPLINK_PORT: only a data member serves it");
    }
    if (s.uplink_port && !uplink_tls) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_UPLINK_PORT needs KYTHIRA_METAL_UPLINK_TLS_CERT, _KEY and _CA (or the "
            "node's): the uplink knows boot nodes by their client certificates");
    }
    if (s.boot_port && !s.has(m::boot_role)) {
        throw std::invalid_argument("KYTHIRA_METAL_BOOT_PORT: only a boot node serves it");
    }
    if (!s.image_s3.endpoint.empty()) {
        const bool https = s.image_s3.endpoint.starts_with("https://");
        if (!s.boot_port) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_IMAGE_S3_ENDPOINT: only a boot node serving the boot surface "
                "fetches images");
        }
        if (!m::s3_endpoint_host(s.image_s3.endpoint) ||
            (!https && !(s.plaintext && s.image_s3.endpoint.starts_with("http://")))) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_IMAGE_S3_ENDPOINT: expected https://host[:port] (http:// only "
                "with --insecure-plaintext)");
        }
        if (https && s.image_s3_ca.empty()) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_IMAGE_S3_CA (or the node's CA) is required to verify S3");
        }
    }
    if (!s.dnsmasq.binary.empty()) {
        if (!s.boot_port) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_DNSMASQ: only a boot node serving the boot surface "
                "(KYTHIRA_METAL_BOOT_PORT, or apart from data) runs dnsmasq");
        }
        if (auto e = m::dnsmasq_child::fault(s.dnsmasq)) {
            throw std::invalid_argument("KYTHIRA_METAL_DNSMASQ: " + *e);
        }
    }
    if (s.has(m::front_end_role) != s.has(m::gateway_role)) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_ROLES: gateway and front_end run together until the layers split");
    }
    if (s.has(m::gateway_role) && s.static_keys_file.empty()) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_STATIC_KEYS_FILE is required: the admin API authenticates callers "
            "with it");
    }
    if (s.has(m::gateway_role) && !s.plaintext && (s.tls_cert.empty() || s.tls_key.empty())) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_TLS_CERT and _TLS_KEY (or the node's) are required for the admin API");
    }
    if (s.simulated && !s.has(m::boot_role) && !s.has(m::data_role)) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_SIMULATED_HOSTS needs the boot role (the simulated driver) or the data "
            "role (the hosts' side)");
    }
    return s;
}

/// The module's multi_raft types on a node whose transport is `Host`'s.
template<typename Host>
using module_host_types = m::metal_host_types<typename Host::client_type, typename Host::view_type>;

template<typename Host> class metal_module final : public sn::service_module<Host> {
public:
    using types = module_host_types<Host>;
    using raft_host = kythira::multi_raft<types, std::string, std::uint64_t>;
    using group_node_type = typename raft_host::group_node_type;
    using registry_type = m::raft_registry<group_node_type>;
    using authorizer_type = kythira::aws_auth::static_key_authorizer;
    using api_type = m::metal_api<authorizer_type>;

    /// @param standalone metal_node's module: the data directory is the
    ///        node's own and the Raft tuning is read under its bare names.
    explicit metal_module(bool standalone = false) : _standalone(standalone) {}
    metal_module(const metal_module&) = delete;
    auto operator=(const metal_module&) -> metal_module& = delete;
    metal_module(metal_module&&) = delete;
    auto operator=(metal_module&&) -> metal_module& = delete;
    ~metal_module() override { stop(); }

    [[nodiscard]] auto name() const -> std::string_view override { return "metal"; }
    [[nodiscard]] auto number() const -> std::uint8_t override { return sn::module_numbers::metal; }
    [[nodiscard]] auto env_prefix() const -> std::string_view override { return "KYTHIRA_METAL_"; }
    [[nodiscard]] auto data_subdir() const -> std::string override {
        return _standalone ? std::string() : std::string("metal");
    }
    /// The KMS seals BMC credentials when a key is named, and unseals
    /// them on a boot node that names its principal.
    [[nodiscard]] auto starts_after() const -> std::vector<std::string> override {
        return _settings.bmc_kms_key.empty() && _settings.bmc_unseal_arn.empty()
                   ? std::vector<std::string>{}
                   : std::vector<std::string>{"kms"};
    }

    [[nodiscard]] auto configure(const sn::env_lookup& raw) -> std::optional<std::string> override {
        try {
            _settings = settings_from_env(
                raw, _standalone ? raw : sn::module_tuning(raw, "KYTHIRA_METAL_"), data_subdir());
            if (_settings.has(m::gateway_role)) {
                _authorizer = std::make_unique<authorizer_type>(
                    kythira::aws_auth::parse_static_keys(module_detail::read_file(
                        _settings.static_keys_file, "KYTHIRA_METAL_STATIC_KEYS_FILE")),
                    _settings.partition);
                _authorizer->register_service(m::metal_static_roles());
            }
        } catch (const std::exception& e) {
            return std::string(e.what());
        }
        return std::nullopt;
    }

    /// The registry group, voted by every member; none on a boot node
    /// apart, which reaches the registry over the uplink.
    void register_groups(Host& host, const sn::group_space& space) override {
        if (_settings.without_data()) {
            setup_without_data();
            return;
        }
        _group = space.to_host(m::registry_local_group);
        _raft = std::make_unique<raft_host>(m::metal_raft_config<types>(
            host.node_id(), typename types::network_client_type{host.client()},
            host.server_for(space), _settings.data_dir, _settings.timing, _settings.log_level));
        if (!_raft->has_group(_group)) {
            // A member joining a running registry (task 14a) opens its
            // replica as a learner, empty, and waits for the leader's
            // snapshot; it never campaigns until it is promoted.
            _raft->create_group(m::registry_group_descriptor(
                _group, _settings.voters,
                _settings.joining ? std::vector{_settings.node_id}
                                  : std::vector<kythira::host_node_id>{}));
        }
        auto* node = _raft->group_node(_group);
        if (node == nullptr) {
            throw std::runtime_error("metal: the registry group did not open on this node");
        }
        _registry = std::make_unique<registry_type>(*node, _settings.propose_timeout);
        _membership = std::make_unique<m::raft_membership<group_node_type>>(*node);
        if (!_settings.host_ca.empty()) {
            _checks = std::make_unique<m::checks_verifier>(_settings.host_ca);
        }
        setup_enrollment();
        m::workflow_config wc;
        wc.step_deadline_ms = _settings.step_deadline.count();
        wc.actor = "workflow@" + kythira::host_node_id_text(_settings.node_id);
        _engine = std::make_unique<m::workflow_engine>(*_registry, wc);
        if (_settings.has(m::boot_role)) {
            if (_settings.simulated) {
                _fleet = std::make_unique<m::simulated_fleet>();
                log_power_actions(*_fleet);
                _drivers = std::make_unique<m::simulated_drivers>(*_fleet);
                _environment = std::make_unique<m::simulated_environment>(*_fleet, *_registry);
            }
            _agent = std::make_unique<m::boot_agent>(_settings.boot_node_id, *_registry,
                                                     power_drivers());
            if (_settings.boot_port) {
                _local_uplink = std::make_unique<m::local_uplink>(
                    *_registry, _settings.boot_node_id, [] { return now_ms(); });
                _local_uplink->take_checks(_checks.get());
                if (_enrollment) {
                    _local_uplink->take_enrollment(_enrollment);
                }
                setup_boot_surface(*_local_uplink);
            }
        } else if (_settings.simulated) {
            // The hosts' side alone: a boot node apart powers them, and the
            // leader's simulated environment plays each powered step's boot
            // against the registry (simulated_environment::tick).
            _fleet = std::make_unique<m::simulated_fleet>();
            _environment = std::make_unique<m::simulated_environment>(*_fleet, *_registry);
        }
        // The owning services (task 11): remote links where configured,
        // simulated ones beside simulated hosts, none otherwise.
        kythira::mtls::client_config cc;
        cc.cert_path = _settings.tls_cert;
        cc.key_path = _settings.tls_key;
        cc.ca_path = _settings.tls_ca;
        cc.plaintext = _settings.plaintext;
        cc.timeout = std::chrono::milliseconds(10'000);
        _link_client = std::make_unique<kythira::mtls::client>(cc);
        for (const auto& [which, url] : _settings.service_endpoints) {
            _links[which] =
                std::make_unique<m::remote_host_service>(which, [this, url](std::string body) {
                    return _link_client->request("POST", url, std::string(m::link_path),
                                                 std::move(body), m::link_content_type,
                                                 "kythira-metal");
                });
        }
        if (_environment) {
            _simulated_services = std::make_unique<m::simulated_services>();
            _environment->play_services = false;
            if (_enrollment) {
                // With a CA the simulated hosts enroll through it, each
                // with a TPM seeded from its serial (task 8b-4): register
                // them with `kythira-metal simulated-ek-hash <serial>`.
                _environment->enroll_through = &_enrollment;
                _environment->renew_through = &_renewal;
                _environment->renew_every_ms = _settings.simulated_renew.count();
            }
        }
        _service_agent = std::make_unique<m::service_agent>(
            *_registry,
            [this](m::owning_service which) -> m::host_service* {
                if (auto it = _links.find(which); it != _links.end()) {
                    return it->second.get();
                }
                return _simulated_services ? &_simulated_services->get(which) : nullptr;
            },
            m::service_agent_config{.actor = "services@" +
                                             kythira::host_node_id_text(_settings.node_id)});
        // Released drives are sanitized through the host's helm (task 16c);
        // without a relay a sanitize step waits and its deadline fails it.
        _sanitize_agent = std::make_unique<m::sanitize_agent>(
            *_registry,
            [this](const m::host_record& h) -> m::drive_sanitizer* {
                if (h.kind != m::host_kind::antikythera || helm() == nullptr) {
                    return nullptr;
                }
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
                return _helm_sanitizer.get();
#else
                // Only service VMs hold drives to sanitize, and they run
                // only on cardless hosts, which this build does not serve.
                return nullptr;
#endif
            },
            "sanitize@" + kythira::host_node_id_text(_settings.node_id));
        (void)helm();  // and helm's reports into the records, on the leader
    }

    /// The `helm` drivers over the EC2 module's helm relay, made on first
    /// use; null without KYTHIRA_METAL_HELM_RELAY.
    auto helm() -> m::helm_drivers* {
        if (_settings.helm_relay.empty()) {
            return nullptr;
        }
        if (!_helm) {
            kythira::mtls::client_config cc;
            cc.cert_path = _settings.tls_cert;
            cc.key_path = _settings.tls_key;
            cc.ca_path = _settings.tls_ca;
            cc.plaintext = _settings.plaintext;
            cc.timeout = std::chrono::milliseconds(10'000);
            _helm_client = std::make_unique<kythira::mtls::client>(cc);
            _helm = std::make_unique<m::helm_drivers>([this](std::string body) {
                return _helm_client->request("POST", _settings.helm_relay,
                                             std::string(m::helm_relay_path), std::move(body),
                                             "application/json", "kythira-metal");
            });
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
            _helm_sanitizer = std::make_unique<m::helm_drive_sanitizer>(_helm->relay());
#endif
            if (_registry) {
                _helm_reports = std::make_unique<m::helm_report_agent>(
                    *_registry, _helm->relay(),
                    "helm-reports@" + kythira::host_node_id_text(_settings.node_id));
                _helm_records = std::make_unique<m::helm_records_agent>(*_registry, _helm->relay());
            }
        }
        return _helm.get();
    }

    void start(sn::module_registry& registry) override {
        if (!_settings.bmc_kms_key.empty() || !_settings.bmc_unseal_arn.empty()) {
            _kms = registry.lookup<sn::kms_endpoint>(std::string(sn::interface_names::kms_client));
            if (!_kms) {
                throw std::invalid_argument(
                    "KYTHIRA_METAL_BMC_KMS_KEY / _BMC_UNSEAL_ARN: no KMS module on this node "
                    "publishes a client");
            }
        }
        if (!_settings.bmc_kms_key.empty()) {
            _sealer = std::make_unique<m::kms_credential_sealer>(*_kms, _settings.bmc_kms_key);
        }
        if (!_settings.bmc_unseal_arn.empty()) {
            aws_auth::principal_context who;
            who.arn = _settings.bmc_unseal_arn;
            who.account = *module_detail::unseal_account(_settings.bmc_unseal_arn);
            _unsealer = std::make_unique<m::kms_credential_unsealer>(*_kms, std::move(who));
        }
        if (_raft) {
            _raft->start();
            _raft_running = true;
            _driving = true;
            _driver = std::thread([this] { drive(); });
        }
        if (_boot_server) {
            restore_last_copy();
        }
        _working = true;
        _worker = std::thread([this] { work(); });
        if (_settings.uplink_port) {
            start_uplink_listener();
        }
        if (_boot_server) {
            start_boot_listener();
        }
        if (_settings.has(m::gateway_role)) {
            _api = std::make_unique<api_type>(
                *_authorizer, this->registry(), _sealer.get(),
                m::metal_api_config{.partition = _settings.partition, .region = _settings.region});
            _api->set_membership(_membership.get());
            kythira::https::server_config hc;
            hc.bind_address = _settings.api_bind;
            hc.port = _settings.api_port;
            hc.tls_cert_path = _settings.tls_cert;
            hc.tls_key_path = _settings.tls_key;
            hc.insecure_plaintext = _settings.plaintext;
            hc.max_body_bytes = std::uint64_t{256} * 1024;
            _server = std::make_unique<kythira::https::server>(
                hc,
                [this](const kythira::https::request& req, const kythira::https::request_context&) {
                    return handle(req);
                },
                [](bool warning, std::string_view message) {
                    std::cerr << "metal: listener: " << (warning ? "warning: " : "") << message
                              << std::endl;
                });
            _server->start();
        }
        _started = true;
        const auto port_text = [](const std::unique_ptr<kythira::https::server>& srv) {
            return srv ? std::to_string(srv->port()) : std::string("off");
        };
        std::cout << "metal " << kythira::host_node_id_text(_settings.node_id)
                  << " ready: roles=" << m::metal_role_names(_settings.roles) << " group=" << _group
                  << " members=" << _settings.voters.size() << " api=" << port_text(_server)
                  << " uplink=" << port_text(_uplink_server)
                  << " boot=" << port_text(_boot_listener)
                  << " simulated=" << (_settings.simulated ? "on" : "off") << std::endl;
    }

    void drain() override {
        if (_server) {
            _server->stop();
        }
        if (_uplink_server) {
            _uplink_server->stop();
        }
        if (_boot_listener) {
            _boot_listener->stop();
        }
    }

    void stop() override {
        _started = false;
        drain();
        stop_worker();
        if (_dnsmasq) {
            _dnsmasq->stop();
        }
        _driving.store(false, std::memory_order_release);
        if (_driver.joinable()) {
            _driver.join();
        }
        // The group stops before what reads it: stopping rejects every
        // pending proposal a handler may be waiting on.
        if (_raft && _raft_running) {
            _raft->stop();
            _raft_running = false;
        }
    }

    [[nodiscard]] auto health() const -> sn::module_health override {
        if (!_started) {
            return {false, "not started"};
        }
        return {true, {}};
    }

    [[nodiscard]] auto metrics() const -> std::vector<sn::module_metric> override {
        if (_settings.apart()) {
            return {{"boot_uplink_connected",
                     _boot_server && _boot_server->connected() ? 1.0 : 0.0,
                     {}},
                    {"workflow_passes", double(_passes.load()), {}}};
        }
        if (_remote_registry) {
            return {{"registry_index", double(_remote_registry->held_index()), {}}};
        }
        if (!_raft || !_registry) {
            return {};
        }
        return {{"leader", _registry->leads() ? 1.0 : 0.0, {}},
                {"workflow_passes", double(_passes.load()), {}},
                {"raft_term_sum", sn::raft_term_sum(*_raft), {}}};
    }

    /// The API's port once started (tests pass port 0).
    [[nodiscard]] auto api_port() const -> std::uint16_t { return _server ? _server->port() : 0; }
    /// Whether this member leads the registry group.
    [[nodiscard]] auto leads() const -> bool { return _registry && _registry->leads(); }
    /// Whether this member knows who leads (itself or a peer it has heard
    /// from); a follower answers 503 until it does.
    [[nodiscard]] auto knows_leader() const -> bool {
        return _registry && _registry->leader().has_value();
    }
    /// The registry, for tests.
    [[nodiscard]] auto registry() -> m::registry_access& {
        return _registry ? static_cast<m::registry_access&>(*_registry) : *_remote_registry;
    }
    /// The simulated hosts, when on (tests make them fail).
    [[nodiscard]] auto environment() -> m::simulated_environment* { return _environment.get(); }
    [[nodiscard]] auto fleet() -> m::simulated_fleet* { return _fleet.get(); }
    /// The simulated owning services, beside simulated hosts.
    [[nodiscard]] auto services() -> m::simulated_services* { return _simulated_services.get(); }
    /// The boot uplink's and the boot surface's ports once started (0 when
    /// off).
    [[nodiscard]] auto uplink_port() const -> std::uint16_t {
        return _uplink_server ? _uplink_server->port() : 0;
    }
    [[nodiscard]] auto boot_port() const -> std::uint16_t {
        return _boot_listener ? _boot_listener->port() : 0;
    }
    /// The boot surface, on a boot node.
    /// Where the boot surface finds images (the S3 image cache, or the
    /// directory alone).
    [[nodiscard]] auto images() -> m::image_store* { return _images.get(); }
    /// The boot node's dnsmasq, when it runs one.
    [[nodiscard]] auto dnsmasq() -> m::dnsmasq_child* { return _dnsmasq.get(); }
    [[nodiscard]] auto boot_server() -> m::boot_server* { return _boot_server.get(); }

private:
    [[nodiscard]] static auto now_ms() -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    /// One line per simulated power action, which the container scenario
    /// counts across every process that ever drove a host (task 14-2).
    auto log_power_actions(m::simulated_fleet& fleet) -> void {
        fleet.on_power_action(
            [id = _settings.boot_node_id](std::uint64_t host, std::string_view action) {
                std::cout << "metal: simulated host " << host << " " << action << " by " << id
                          << std::endl;
            });
    }

    /// A node apart from data: the uplink client, then a boot node's last
    /// copy, boot surface and agent over the uplink, and the API layers'
    /// registry over the same uplink (task 14, registry_link.hpp).
    auto setup_without_data() -> void {
        kythira::mtls::client_config cc;
        cc.cert_path = _settings.uplink_cert;
        cc.key_path = _settings.uplink_key;
        cc.ca_path = _settings.uplink_ca;
        cc.timeout = std::chrono::milliseconds(10'000);
        _uplink_client = std::make_unique<kythira::mtls::client>(cc);
        const auto transport = [this](std::string_view method, std::string_view path,
                                      std::string body) {
            return uplink_call(method, path, std::move(body));
        };
        if (_settings.has(m::gateway_role)) {
            _remote_registry = std::make_unique<m::remote_registry>(transport);
        }
        if (_settings.has(m::boot_role)) {
            setup_apart(transport);
        }
    }

    /// A boot node apart: the last copy, the boot surface and the agent
    /// over the uplink.
    auto setup_apart(const m::boot_uplink_transport& transport) -> void {
        _remote_uplink = std::make_unique<m::remote_uplink>(transport);
        if (_settings.simulated) {
            // The power side alone: the hosts' side of a simulated fleet
            // plays against the registry, which this node does not hold.
            _fleet = std::make_unique<m::simulated_fleet>();
            log_power_actions(*_fleet);
            _drivers = std::make_unique<m::simulated_drivers>(*_fleet);
        }
        _agent = std::make_unique<m::boot_agent>(_settings.boot_node_id,
                                                 static_cast<m::power_step_link&>(*_remote_uplink),
                                                 power_drivers());
        setup_boot_surface(*_remote_uplink);
    }

    /// Each host's power driver on this boot node: simulated hosts' from
    /// the simulated fleet, Redfish and IPMI hosts' built from their power
    /// settings with the login unsealed here (task 10d), `helm` hosts'
    /// over the EC2 module's helm relay (task 16c); `manual` needs none.
    auto power_drivers() -> m::boot_agent::driver_lookup {
        m::ipmi_settings ipmi;
        ipmi.ipmitool = _settings.ipmitool;
        _bmc = std::make_unique<m::bmc_drivers>(
            [this]() -> m::credential_unsealer* { return _unsealer.get(); },
            [](const m::power_settings& p) -> m::tpm2::decoded<m::redfish_transport> {
                auto ep = m::parse_bmc_url(p.address);
                if (!ep) {
                    return m::tpm2::decoded<m::redfish_transport>::fail(ep.error());
                }
                if (p.certificate_pin.size() != 32) {
                    return m::tpm2::decoded<m::redfish_transport>::fail(
                        "the host has no BMC certificate pin");
                }
                return m::pinned_bmc_transport(std::move(ep).value(), p.certificate_pin);
            },
            std::move(ipmi));
        auto simulated = _drivers ? _drivers->lookup() : m::boot_agent::driver_lookup{};
        return [this, simulated = std::move(simulated)](const m::host_record& h) -> m::host_power* {
            if (h.power.driver == m::power_driver::simulated) {
                return simulated ? simulated(h) : nullptr;
            }
            if (h.power.driver == m::power_driver::helm) {
                auto* helm_drivers = helm();
                return helm_drivers == nullptr ? nullptr : helm_drivers->lookup(h);
            }
            return _bmc->lookup(h);
        };
    }

    auto setup_boot_surface(m::boot_uplink& uplink) -> void {
        m::boot_config bc;
        if (!_settings.ipxe_binary.empty()) {
            bc.ipxe_binary = _settings.ipxe_binary;
        }
        bc.discovery_image = _settings.discovery_image;
        bc.wipe_image = _settings.wipe_image;
        std::error_code ec;
        std::filesystem::create_directories(_settings.image_dir, ec);
        if (_settings.image_s3.endpoint.empty()) {
            _images = std::make_unique<m::directory_image_store>(_settings.image_dir);
        } else {
            kythira::mtls::client_config cc;
            cc.ca_path = _settings.image_s3_ca;
            cc.client_certificate = false;
            cc.plaintext = _settings.image_s3.endpoint.starts_with("http://");
            cc.max_body_bytes = _settings.image_s3_max_bytes;
            cc.timeout = std::chrono::minutes(10);
            cc.pooled_per_endpoint = 1;
            _image_client = std::make_unique<kythira::mtls::client>(cc);
            _images = std::make_unique<m::s3_image_cache>(
                _settings.image_dir, m::make_s3_fetch(_settings.image_s3, *_image_client));
        }
        if (!_settings.dnsmasq.binary.empty()) {
            _dnsmasq = std::make_unique<m::dnsmasq_child>(_settings.dnsmasq, bc);
        }
        _boot_server = std::make_unique<m::boot_server>(std::move(bc), uplink, *_images);
        if (!_settings.boot_cache_key_file.empty()) {
            _boot_cache = std::make_unique<m::boot_snapshot_cache>(
                _settings.data_dir / "boot-snapshot.sealed",
                module_detail::cache_key(_settings.boot_cache_key_file), _settings.boot_node_id);
        }
    }

    /// Serves the last copy until the first snapshot arrives
    /// (Requirement 14.5).
    auto restore_last_copy() -> void {
        if (!_boot_cache) {
            return;
        }
        auto last = _boot_cache->load();
        if (!last) {
            std::cerr << "metal: boot: no last copy to serve: " << last.error() << std::endl;
            return;
        }
        _saved_applied = last.value().applied;
        _boot_server->restore(std::move(last).value());
        std::cout << "metal: boot: serving the last copy at entry " << _saved_applied
                  << " until the data layer answers" << std::endl;
    }

    /// One boot-node pass: a fresh snapshot (kept as the last copy when it
    /// moved on), then the power steps.
    auto boot_pass(std::int64_t now) -> void {
        if (_boot_server && _boot_server->refresh() && _boot_cache) {
            const auto snap = _boot_server->current();
            if (snap && snap->applied != _saved_applied && _boot_cache->save(*snap)) {
                _saved_applied = snap->applied;
            }
        }
        if (_dnsmasq) {
            // The last copy counts: dnsmasq serves while the data layer is
            // away, as the boot surface does.
            const auto snap = _boot_server->current();
            _dnsmasq->pass(snap.get(), now);
            // An exit it was not asked for (a new configuration's restart
            // leaves a child running): the supervisor starts it again.
            if (_dnsmasq->child().last_exit() != _dnsmasq_exit) {
                _dnsmasq_exit = _dnsmasq->child().last_exit();
                if (!_dnsmasq->child().running()) {
                    std::cerr << "metal: boot: dnsmasq " << _dnsmasq_exit
                              << "; started again after a delay" << std::endl;
                }
            }
            if (_dnsmasq->last_error() != _dnsmasq_error) {
                _dnsmasq_error = _dnsmasq->last_error();
                if (!_dnsmasq_error.empty()) {
                    std::cerr << "metal: boot: dnsmasq: " << _dnsmasq_error << std::endl;
                }
            }
        }
        if (_settings.apart() && _agent) {
            (void)_agent->tick(now);
        }
    }

    /// One uplink call, to the member that answered last, then the others;
    /// a member that does not lead names the leader's uplink, which is
    /// tried next.
    auto uplink_call(std::string_view method, std::string_view path, std::string body)
        -> std::optional<std::pair<unsigned, std::string>> {
        const std::scoped_lock lock(_uplink_mutex);
        const auto& urls = _settings.uplink_urls;
        const auto content_type =
            body.empty() ? std::string_view() : std::string_view("application/json");
        const auto once = [&](const std::string& url) {
            return _uplink_client->request(method, url, std::string(path), body, content_type,
                                           "kythira-metal-boot");
        };
        std::optional<std::pair<unsigned, std::string>> last;
        for (std::size_t i = 0; i < urls.size(); ++i) {
            const auto at = (_uplink_at + i) % urls.size();
            auto r = once(urls[at]);
            if (r && r->first == 307) {
                boost::system::error_code ec;
                const auto v = boost::json::parse(r->second, ec);
                const auto* o = ec ? nullptr : v.if_object();
                const auto* to = o == nullptr ? nullptr : o->if_contains("UplinkEndpoint");
                if (to != nullptr && to->is_string()) {
                    r = once(std::string(to->as_string()));
                }
            }
            if (r && r->first != 307 && r->first != 503) {
                _uplink_at = at;
                return r;
            }
            if (r) {
                last = std::move(r);
            }
        }
        return last;
    }

    auto start_uplink_listener() -> void {
        kythira::https::server_config hc;
        hc.bind_address = _settings.uplink_bind;
        hc.port = *_settings.uplink_port;
        hc.tls_cert_path = _settings.uplink_cert;
        hc.tls_key_path = _settings.uplink_key;
        hc.client_ca_path = _settings.uplink_ca;
        hc.max_body_bytes = std::uint64_t{64} * 1024;
        _uplink_server = std::make_unique<kythira::https::server>(
            hc,
            [this](const kythira::https::request& req, const kythira::https::request_context& ctx) {
                return handle_uplink(req, ctx);
            },
            [](bool warning, std::string_view message) {
                std::cerr << "metal: uplink listener: " << (warning ? "warning: " : "") << message
                          << std::endl;
            });
        _uplink_server->start();
    }

    auto handle_uplink(const kythira::https::request& req,
                       const kythira::https::request_context& ctx) -> kythira::https::response {
        namespace http = boost::beast::http;
        const auto reply = [&req](unsigned status, std::string_view type, std::string body) {
            kythira::https::response res{static_cast<http::status>(status), req.version()};
            res.set(http::field::content_type, std::string(type));
            res.body() = std::move(body);
            res.keep_alive(req.keep_alive());
            res.prepare_payload();
            return res;
        };
        const auto json = [&](unsigned status, boost::json::object o) {
            return reply(status, "application/json", boost::json::serialize(o));
        };
        const auto key =
            ctx.client_verified ? m::api_detail::unhex(ctx.client_key_sha256_hex) : std::nullopt;
        if (!key) {
            return json(403, {{"message", "the boot uplink needs a verified client certificate"}});
        }
        if (!_registry->leads()) {
            const auto leader = _registry->leader();
            const auto url =
                leader ? _settings.peer_uplink_urls.find(kythira::host_node_id_text(*leader))
                       : _settings.peer_uplink_urls.end();
            if (url == _settings.peer_uplink_urls.end()) {
                return json(503, {{"message", "no registry leader is known yet; retry shortly"}});
            }
            auto res = json(307, {{"__type", "NotLeaderException"},
                                  {"Leader", kythira::host_node_id_text(*leader)},
                                  {"UplinkEndpoint", url->second}});
            res.set(http::field::location, url->second + std::string(req.target()));
            return res;
        }
        const auto target = std::string_view(req.target());
        const auto path = target.substr(0, target.find('?'));
        if (path.starts_with("/kythira-metal/v1/host/renew/")) {
            // An enrolled host renewing under its current certificate
            // (task 8b-3); the leader answers, as for a boot node.
#if defined(KYTHIRA_METAL_HAS_HOST_CA) && KYTHIRA_METAL_HAS_HOST_CA
            if (_enrollment) {
                const auto a = m::serve_host_renewal(
                    *_registry, _issuer, req.method_string(), path, req.body(), ctx.client_uri_sans,
                    ctx.client_serial_hex, now_ms(), ctx.client_key_sha256_hex);
                if (a) {
                    return reply(a->status, "application/json", a->body);
                }
            }
#endif
            return json(501, {{"message",
                               "this data layer has no CA to renew host certificates "
                               "with"}});
        }
        if (m::is_registry_link_path(path)) {
            // Only a front end the operator listed (task 14).
            if (std::ranges::find(_settings.front_end_keys, *key) ==
                _settings.front_end_keys.end()) {
                return json(403, {{"message", "no front end is listed with this certificate"}});
            }
            const auto out =
                m::serve_registry_link(*_registry, req.method_string(), path, req.body());
            return reply(out->status, out->content_type, out->body);
        }
        const auto out = m::serve_boot_uplink(*_registry, req.method_string(), path, req.body(),
                                              *key, now_ms(), _checks.get(), &_enrollment);
        return reply(out.status, out.content_type, out.body);
    }

    /// The hosts' CA, when its key is configured, and the enrollment the
    /// boot surface and the uplink serve with it (task 8b).
    auto setup_enrollment() -> void {
#if defined(KYTHIRA_METAL_HAS_HOST_CA) && KYTHIRA_METAL_HAS_HOST_CA
        if (_settings.host_ca_key.empty()) {
            return;
        }
        auto cert =
            _settings.host_ca_cert.empty()
                ? module_detail::read_file(_settings.host_ca, "KYTHIRA_METAL_HOST_CA")
                : module_detail::read_file(_settings.host_ca_cert, "KYTHIRA_METAL_HOST_CA_CERT");
        auto key = module_detail::read_file(_settings.host_ca_key, "KYTHIRA_METAL_HOST_CA_KEY");
        if (_settings.host_ca_chain.empty()) {
            _host_ca.emplace(raft::testing::certificate_authority::from_existing(std::move(cert),
                                                                                 std::move(key)));
        } else {
            _host_ca.emplace(raft::testing::certificate_authority::from_existing(
                std::move(cert), std::move(key),
                module_detail::read_file(_settings.host_ca_chain, "KYTHIRA_METAL_HOST_CA_CHAIN")));
        }
        _issuer = m::ca_issuer(*_host_ca);
        _enrollment = m::make_enrollment_handler(*_registry, _issuer);
        _renewal = m::make_renewal_handler(*_registry, _issuer);
#endif
    }

    auto start_boot_listener() -> void {
        kythira::https::server_config hc;
        hc.bind_address = _settings.boot_bind;
        hc.port = *_settings.boot_port;
        hc.tls_cert_path = _settings.tls_cert;
        hc.tls_key_path = _settings.tls_key;
        hc.insecure_plaintext = _settings.plaintext;
        hc.max_body_bytes = std::uint64_t{64} * 1024;
        _boot_listener = std::make_unique<kythira::https::server>(
            hc,
            [](const kythira::https::request& req, const kythira::https::request_context&) {
                // Every request is answered by the stream handler below.
                kythira::https::response res{boost::beast::http::status::internal_server_error,
                                             req.version()};
                res.prepare_payload();
                return res;
            },
            [](bool warning, std::string_view message) {
                std::cerr << "metal: boot listener: " << (warning ? "warning: " : "") << message
                          << std::endl;
            });
        _boot_listener->set_stream_handler(
            [this](const kythira::https::request& req, const kythira::https::request_context&) {
                return std::optional(handle_boot(req));
            });
        _boot_listener->start();
    }

    /// The boot surface: a script, a provisioning file or an answer as one
    /// piece, an image read from the store as it is sent.
    auto handle_boot(const kythira::https::request& req) -> kythira::https::streaming_response {
        namespace http = boost::beast::http;
        auto out = _boot_server->handle(m::boot_request{.method = std::string(req.method_string()),
                                                        .target = std::string(req.target()),
                                                        .body = req.body()});
        kythira::https::streaming_response res;
        res.head = kythira::https::response{static_cast<http::status>(out.status), req.version()};
        res.head.set(http::field::content_type,
                     out.file ? std::string("application/efi") : out.content_type);
        res.head.keep_alive(req.keep_alive());
        if (out.file) {
            auto in = std::make_shared<std::ifstream>(*out.file, std::ios::binary);
            res.next = [in](std::string& chunk) {
                chunk.resize(std::size_t{1} << 20U);
                in->read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
                chunk.resize(static_cast<std::size_t>(in->gcount()));
                return !chunk.empty();
            };
        } else {
            auto body = std::make_shared<std::string>(std::move(out.body));
            res.next = [body, sent = false](std::string& chunk) mutable {
                if (sent) {
                    return false;
                }
                chunk = std::move(*body);
                sent = true;
                return true;
            };
        }
        return res;
    }

    auto handle(const kythira::https::request& req) -> kythira::https::response {
        namespace http = boost::beast::http;
        const auto reply = [&req](http::status status, std::string body) {
            kythira::https::response res{status, req.version()};
            res.set(http::field::content_type, std::string(m::api_content_type));
            res.body() = std::move(body);
            res.keep_alive(req.keep_alive());
            res.prepare_payload();
            return res;
        };
        // Apart from data (task 14) every front end serves: the registry
        // link finds the leader.
        if (_registry && !_registry->leads()) {
            const auto leader = _registry->leader();
            const auto url = leader ? _settings.peer_urls.find(kythira::host_node_id_text(*leader))
                                    : _settings.peer_urls.end();
            if (url == _settings.peer_urls.end()) {
                return reply(http::status::service_unavailable,
                             boost::json::serialize(boost::json::object{
                                 {"__type", "ServiceUnavailableException"},
                                 {"message", "no registry leader is known yet; retry shortly"}}));
            }
            auto res = reply(http::status::temporary_redirect,
                             boost::json::serialize(boost::json::object{
                                 {"__type", "NotLeaderException"},
                                 {"message", "this member does not lead the registry"},
                                 {"Leader", kythira::host_node_id_text(*leader)},
                                 {"LeaderEndpoint", url->second}}));
            res.set(http::field::location, url->second + std::string(req.target()));
            return res;
        }
        m::api_request in;
        in.method = std::string(req.method_string());
        const auto target = std::string_view(req.target());
        const auto q = target.find('?');
        in.path = std::string(target.substr(0, q));
        in.query = q == std::string_view::npos ? std::string() : std::string(target.substr(q + 1));
        for (const auto& f : req) {
            in.headers.emplace_back(std::string(f.name_string()), std::string(f.value()));
        }
        in.body = req.body();
        const auto out = _api->handle(in);
        return reply(static_cast<http::status>(out.status), out.body);
    }

    auto drive() -> void {
        while (_driving.load(std::memory_order_acquire)) {
            try {
                (void)_raft->tick();
            } catch (const std::exception& e) {
                std::cerr << "metal: raft tick failed: " << e.what() << std::endl;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }

    /// The leader's passes: the workflow engine, the boot agent and the
    /// simulated hosts, in that order, each reading the leader's state.
    /// Every boot node also takes its snapshot; a boot node apart drives
    /// its power steps over the uplink.
    auto work() -> void {
        std::unique_lock lock(_work_mutex);
        const auto interval =
            _settings.apart() ? _settings.boot_refresh : _settings.workflow_interval;
        std::int64_t last_refresh = 0;
        while (!_work_cv.wait_for(lock, interval, [this] { return !_working.load(); })) {
            if (_boot_server) {
                const auto now = now_ms();
                if (_settings.apart() || now - last_refresh >= _settings.boot_refresh.count()) {
                    last_refresh = now;
                    try {
                        boot_pass(now);
                        ++_passes;
                    } catch (const std::exception& e) {
                        std::cerr << "metal: boot pass failed: " << e.what() << std::endl;
                    }
                }
            }
            if (!_registry) {
                continue;
            }
            if (!_registry->leads()) {
                // Leading again later, it tells every service once more.
                _service_agent->reset();
                continue;
            }
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count();
            try {
                (void)_engine->tick(now);
                // Between the engine and the boot agent: a host that just
                // entered booting has its layout and image stored for helm
                // before the boot's power order is recorded (task 16c-3).
                if (_helm_records) {
                    (void)_helm_records->tick(now);
                }
                if (_agent) {
                    (void)_agent->tick(now);
                }
                if (_environment) {
                    (void)_environment->tick(now);
                }
                (void)_service_agent->tick(now);
                (void)_sanitize_agent->tick(now);
                if (_helm_reports) {
                    (void)_helm_reports->tick(now);
                }
                ++_passes;
            } catch (const std::exception& e) {
                std::cerr << "metal: workflow pass failed: " << e.what() << std::endl;
            }
        }
    }

    auto stop_worker() -> void {
        {
            const std::lock_guard lock(_work_mutex);
            _working = false;
        }
        _work_cv.notify_all();
        if (_worker.joinable()) {
            _worker.join();
        }
    }

    bool _standalone;
    metal_settings _settings;
    std::unique_ptr<authorizer_type> _authorizer;
    std::shared_ptr<sn::kms_endpoint> _kms;
    std::unique_ptr<m::credential_sealer> _sealer;
    std::unique_ptr<m::credential_unsealer> _unsealer;
    std::unique_ptr<m::bmc_drivers> _bmc;
    std::uint64_t _group = 0;
    std::unique_ptr<raft_host> _raft;
    std::unique_ptr<registry_type> _registry;
    std::unique_ptr<m::raft_membership<group_node_type>> _membership;
    std::unique_ptr<m::workflow_engine> _engine;
    std::unique_ptr<m::simulated_fleet> _fleet;
    std::unique_ptr<m::simulated_drivers> _drivers;
    std::unique_ptr<m::simulated_environment> _environment;
    std::unique_ptr<m::boot_agent> _agent;
    std::unique_ptr<kythira::mtls::client> _link_client;
    std::map<m::owning_service, std::unique_ptr<m::remote_host_service>> _links;
    std::unique_ptr<m::simulated_services> _simulated_services;
    std::unique_ptr<m::service_agent> _service_agent;
    std::unique_ptr<m::sanitize_agent> _sanitize_agent;
    std::unique_ptr<kythira::mtls::client> _helm_client;
    std::unique_ptr<m::helm_drivers> _helm;
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
    std::unique_ptr<m::helm_drive_sanitizer> _helm_sanitizer;
#endif
    std::unique_ptr<m::helm_report_agent> _helm_reports;
    std::unique_ptr<m::helm_records_agent> _helm_records;
    std::unique_ptr<api_type> _api;
    std::unique_ptr<kythira::https::server> _server;
    // The boot layer (task 5b-2).
    std::unique_ptr<kythira::https::server> _uplink_server;
    std::unique_ptr<kythira::mtls::client> _uplink_client;
    std::mutex _uplink_mutex;
    std::size_t _uplink_at = 0;
    std::unique_ptr<m::remote_uplink> _remote_uplink;
    std::unique_ptr<m::remote_registry> _remote_registry;
    std::unique_ptr<m::checks_verifier> _checks;
#if defined(KYTHIRA_METAL_HAS_HOST_CA) && KYTHIRA_METAL_HAS_HOST_CA
    std::optional<raft::testing::certificate_authority> _host_ca;
    m::host_certificate_issuer _issuer;
#endif
    /// Serves enrollment once a CA key is configured (task 8b); empty
    /// refuses it with 501.
    m::enrollment_handler _enrollment;
    /// Renewal for the simulated hosts, beside `_enrollment` (task 14a-2).
    m::host_renewal_handler _renewal;
    std::unique_ptr<m::local_uplink> _local_uplink;
    std::unique_ptr<kythira::mtls::client> _image_client;
    std::unique_ptr<m::image_store> _images;
    std::unique_ptr<m::boot_server> _boot_server;
    std::unique_ptr<m::boot_snapshot_cache> _boot_cache;
    std::uint64_t _saved_applied = 0;
    std::unique_ptr<m::dnsmasq_child> _dnsmasq;
    std::string _dnsmasq_error;
    std::string _dnsmasq_exit;
    std::unique_ptr<kythira::https::server> _boot_listener;
    bool _raft_running = false;
    std::atomic<bool> _driving{false};
    std::thread _driver;
    std::mutex _work_mutex;
    std::condition_variable _work_cv;
    std::atomic<bool> _working{false};
    std::thread _worker;
    std::atomic<std::uint64_t> _passes{0};
    std::atomic<bool> _started{false};
};

}  // namespace kythira::metal_node
