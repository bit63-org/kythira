// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_node_config.hpp
/// @brief `s3_gateway_node`'s settings, read from the environment
///        (.kiro/specs/s3-compatible-storage/ task 16).
///
/// Every setting is a `KYTHIRA_S3_*` variable; `node_env_help` is what
/// `--help` prints and lists them all. `node_config_from_env` checks them
/// together, so a node that cannot serve stops at start with a message
/// naming the variable (Kinesis Requirement 2.4):
///
///  - the role set must be one `check_layout` (`s3_roles.hpp`) accepts;
///  - a node with the gateway serves the S3 API and needs its listener's
///    TLS material, or `KYTHIRA_S3_INSECURE_PLAINTEXT=1` (tests only);
///  - a front end without the gateway takes calls only from gateways, on
///    the internal listener (task 17); a gateway with
///    `KYTHIRA_S3_FRONT_END_ENDPOINTS` hands its calls to those front ends,
///    and to its own front end in process when it has one and its node id
///    is among them. A front end routes each call again from its `Host`
///    and target, so front ends take the same `KYTHIRA_S3_DOMAINS` and
///    `KYTHIRA_S3_WEBSITE_DOMAINS` as their gateways;
///  - a node with the metadata role that other nodes reach, and every node
///    that reaches one, needs the internal listener's mutual-TLS material:
///    internal calls are authenticated by layer identity
///    (`raft/layer_identity.hpp`), never in plaintext;
///  - the website listener needs its domains.
///
/// **Blob pool** (task 18). `KYTHIRA_S3_PLACEMENT=pool` with
/// `KYTHIRA_S3_BLOB_POOL` (`id@group[:weight],...`), and optionally
/// `KYTHIRA_S3_BLOB_COPIES` and `KYTHIRA_S3_BLOB_WRITE_QUORUM`, is the
/// layout a new cluster starts with: the leading metadata node sets it in
/// the catalog while the catalog has no map yet. Later changes go through
/// the `placement` admin call (`s3_migration.hpp`, task 19), each a
/// background placement move (`s3_placement_mover.hpp`). Every node
/// that reads or writes chunks (front ends and metadata nodes) reaches the
/// blob nodes at `KYTHIRA_S3_BLOB_ENDPOINTS`; a metadata node must be given
/// one for each pool node but itself. `metadata` without `blobs`, and
/// `blobs` without `metadata`, need `KYTHIRA_S3_PLACEMENT=pool`.
///
/// **The index on Raft** (task 16a). With `KYTHIRA_S3_RAFT_PEERS` (every
/// metadata node's Raft address, this one's included) a metadata node runs
/// the index group on Raft with the others, keeps it in RocksDB under
/// `KYTHIRA_S3_DATA_DIR`, and survives a restart; `--help` says whether the
/// binary was built with it. Its `KYTHIRA_S3_METADATA_ENDPOINTS` then name
/// every member's internal listener (the members forward to their leader
/// and copy chunks to each other there), so a node with the front end and
/// the metadata role uses the group in process and reaches the others
/// through it (hybrid). Without peers a metadata node holds its group in
/// process and in memory, alone: it may not be given endpoints, and
/// nothing in its index survives a restart.

#include <kythira/s3/s3_outbound.hpp>
#include <kythira/s3/s3_roles.hpp>

#include <raft/static_keys_file.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::s3 {

/// Reads one environment variable.
using env_lookup = std::function<std::optional<std::string>(std::string_view)>;

/// An address to listen on.
struct listen_address {
    std::string bind = "0.0.0.0";
    std::uint16_t port = 0;
};

struct tls_files {
    std::string cert;
    std::string key;
    /// The bundle peers' certificates chain to (internal listener only).
    std::string ca;
};

struct node_config {
    role_set roles = role_set::all();
    /// This node in layer identities and in co-located placement.
    std::string node_id = "1";
    /// The cluster name in layer identities.
    std::string cluster = "default";
    std::string region = "us-east-1";
    std::string partition = "aws";

    /// The S3 API (gateway): HTTPS, or plaintext for tests.
    listen_address api{"0.0.0.0", 9000};
    tls_files api_tls;
    bool insecure_plaintext = false;
    /// Virtual-hosted addressing domains (`<bucket>.<domain>`).
    std::vector<std::string> domains;
    /// The largest request body (its decoded bytes) a node takes: S3's own
    /// single-PUT limit by default. Bodies stream through every listener
    /// (task 17b), so this bounds a request, not what a node holds.
    std::uint64_t max_request_bytes = std::uint64_t{5} << 30U;

    /// The website endpoint: plain HTTP, as S3's website endpoints are.
    std::optional<listen_address> website;
    std::vector<std::string> website_domains;

    /// The internal listener (metadata and chunk routes), mutual TLS.
    std::optional<listen_address> internal;
    tls_files internal_tls;

    /// The front ends' internal listeners, (node id, "https://host:port"),
    /// that a gateway hands authenticated calls to (task 17). Empty: the
    /// gateway serves through its own front end.
    std::vector<std::pair<std::string, std::string>> front_end_endpoints;

    /// The metadata nodes' internal listeners, (node id,
    /// "https://host:port"): the ones a front end without the metadata
    /// role uses, and on a Raft member every member, this one included.
    std::vector<std::pair<std::string, std::string>> metadata_endpoints;

    /// The index group's members, (node id, "host:port" of its Raft
    /// listener), this node included: the index on Raft. Empty: the group
    /// in process and in memory.
    std::vector<std::pair<std::string, std::string>> raft_peers;
    /// This node's Raft listener (default: all addresses, at its own
    /// entry's port in `raft_peers`). Mutual TLS with the internal
    /// listener's material.
    listen_address raft_listen;

    /// The first start of a node joining a running index group (task 19):
    /// it creates no group of its own and waits to be added as a learner
    /// (an evacuation that names it as a target).
    bool raft_join = false;

    [[nodiscard]] auto raft() const noexcept -> bool { return !raft_peers.empty(); }

    /// Where this node's chunk store lives (blobs role).
    std::filesystem::path data_dir = "s3-data";

    std::vector<aws_auth::static_key> keys;
    bool account_namespaces = false;
    /// SSE-S3's local key provider; empty stores SSE-S3 objects
    /// unencrypted.
    std::string sse_passphrase;

    /// Other services (`kms`, `sqs`, `sns`, `kinesis`, `s3`), and what to
    /// sign requests to them as. Without credentials nothing is sent:
    /// SSE-KMS is refused, notifications and replication are not run.
    service_endpoints endpoints;
    aws_credentials outbound;
    /// The CA bundle outbound HTTPS checks servers against.
    std::string outbound_ca = "/etc/ssl/certs/ca-certificates.crt";

    /// The layout a new cluster starts with (task 18):
    /// `KYTHIRA_S3_PLACEMENT`. None leaves it co-located.
    std::optional<placement_map> placement;
    /// The blob nodes' internal listeners, (node id, "https://host:port").
    std::vector<std::pair<std::string, std::string>> blob_endpoints;

    /// How often each worker runs (metadata nodes only).
    std::chrono::seconds worker_interval{60};
    /// How long a chunk stays unreferenced before the sweeper deletes it.
    std::chrono::seconds sweep_grace{3600};
    /// How long stopping waits for the requests in flight on each
    /// listener to be answered before it cuts their connections: longer
    /// than a front end's calls to its metadata nodes may take (30 s).
    std::chrono::seconds drain_timeout{45};
    /// A PUT waits for every copy of each chunk, not just the write quorum
    /// (the quorum is still what decides success).
    bool wait_all_copies = false;

    /// The metal host this node runs on (task 24): what a blob node
    /// reports on its internal listener so that metal's host link can find
    /// it. 0: not on a metal host.
    std::uint64_t host_id = 0;
    /// Metal's host link (`POST /kythira-metal/v1/host`, task 24) on a
    /// metadata node: mutual TLS with the internal listener's certificate,
    /// metal's node certificates checked against `metal_ca`.
    std::optional<listen_address> metal;
    std::string metal_ca;
};

inline constexpr std::string_view node_env_help =
    "  KYTHIRA_S3_ROLES               gateway,front_end,metadata,blobs (all four)\n"
    "  KYTHIRA_S3_NODE_ID             this node's id (1)\n"
    "  KYTHIRA_S3_CLUSTER             cluster name in layer identities (default)\n"
    "  KYTHIRA_S3_REGION              region (us-east-1)\n"
    "  KYTHIRA_S3_PARTITION           ARN partition (aws)\n"
    "  KYTHIRA_S3_LISTEN              API listener, host:port (0.0.0.0:9000)\n"
    "  KYTHIRA_S3_TLS_CERT            API certificate chain, leaf first (PEM)\n"
    "  KYTHIRA_S3_TLS_KEY             API private key (PEM)\n"
    "  KYTHIRA_S3_INSECURE_PLAINTEXT  1 serves the API over plain HTTP (tests only)\n"
    "  KYTHIRA_S3_DOMAINS             virtual-hosted domains, ','-separated (front\n"
    "                                 ends take the same as their gateways)\n"
    "  KYTHIRA_S3_MAX_REQUEST_BYTES   largest request body taken; bodies stream,\n"
    "                                 so this is not held (5368709120)\n"
    "  KYTHIRA_S3_WEBSITE_LISTEN      website endpoint, host:port (none)\n"
    "  KYTHIRA_S3_WEBSITE_DOMAINS     website domains, ','-separated: a Host of\n"
    "                                 <bucket>.<domain> is served as a website\n"
    "                                 (front ends take the same as their gateways)\n"
    "  KYTHIRA_S3_INTERNAL_LISTEN     internal listener, host:port (none)\n"
    "  KYTHIRA_S3_INTERNAL_TLS_CERT   this node's certificate, with its layer\n"
    "                                 identity kythira://s3/<cluster>/<id>?roles=..\n"
    "  KYTHIRA_S3_INTERNAL_TLS_KEY    its private key\n"
    "  KYTHIRA_S3_INTERNAL_TLS_CA     the cluster CA bundle\n"
    "  KYTHIRA_S3_FRONT_END_ENDPOINTS id=https://host:port,... of the front ends'\n"
    "                                 internal listeners a gateway hands calls to,\n"
    "                                 by prefix (none: its own front end)\n"
    "  KYTHIRA_S3_METADATA_ENDPOINTS  id=https://host:port,... of the metadata\n"
    "                                 nodes' internal listeners (on a Raft member:\n"
    "                                 every member, this node included)\n"
    "  KYTHIRA_S3_RAFT_PEERS          id=host:port,... of every metadata node's\n"
    "                                 Raft listener, this one included: the index\n"
    "                                 on Raft, kept in RocksDB (none: in process\n"
    "                                 and in memory, one metadata node)\n"
    "  KYTHIRA_S3_RAFT_JOIN           1: this node joins a running index group;\n"
    "                                 it waits to be added (an evacuate admin\n"
    "                                 call naming it as a target) instead of\n"
    "                                 starting a group of its own\n"
    "  KYTHIRA_S3_RAFT_LISTEN         Raft listener, host:port (0.0.0.0 at this\n"
    "                                 node's port in KYTHIRA_S3_RAFT_PEERS)\n"
    "  KYTHIRA_S3_DATA_DIR            chunks, and on a Raft member the index,\n"
    "                                 its Raft logs and change log (s3-data)\n"
    "  KYTHIRA_S3_STATIC_KEYS_FILE    access keys, one per line:\n"
    "                                 access-key-id secret account name role\n"
    "  KYTHIRA_S3_ACCOUNT_NAMESPACES  1 gives each account its own bucket names\n"
    "  KYTHIRA_S3_SSE_PASSPHRASE_FILE SSE-S3 key-encryption passphrase (none:\n"
    "                                 SSE-S3 objects are stored unencrypted)\n"
    "  KYTHIRA_S3_SERVICE_ENDPOINTS   service=url,... for kms, sqs, sns, kinesis\n"
    "                                 and s3 (none: AWS's regional endpoints)\n"
    "  KYTHIRA_S3_OUTBOUND_ACCESS_KEY_ID      what calls to them are signed as\n"
    "  KYTHIRA_S3_OUTBOUND_SECRET_ACCESS_KEY  (none: SSE-KMS, notifications and\n"
    "  KYTHIRA_S3_OUTBOUND_SESSION_TOKEN       replication are off)\n"
    "  KYTHIRA_S3_OUTBOUND_CA         CA bundle for outbound HTTPS\n"
    "                                 (/etc/ssl/certs/ca-certificates.crt)\n"
    "  KYTHIRA_S3_PLACEMENT           pool or co_located: the chunk layout a new\n"
    "                                 cluster starts with (later changes: the\n"
    "                                 placement admin call; none: co-located)\n"
    "  KYTHIRA_S3_BLOB_POOL           id@group[:weight],... of the pool's blob\n"
    "                                 nodes; copies spread over groups first\n"
    "  KYTHIRA_S3_BLOB_COPIES         copies of each chunk in the pool (3)\n"
    "  KYTHIRA_S3_BLOB_WRITE_QUORUM   copies a write waits for (2)\n"
    "  KYTHIRA_S3_WAIT_ALL_COPIES     1: a PUT also waits for the copies past\n"
    "                                 the quorum (none: they finish in the\n"
    "                                 background)\n"
    "  KYTHIRA_S3_BLOB_ENDPOINTS      id=https://host:port,... of the blob\n"
    "                                 nodes' internal listeners\n"
    "  KYTHIRA_S3_HOST_ID             the metal host this node runs on, which a\n"
    "                                 blob node reports (KYTHIRA_METAL_HOST_ID,\n"
    "                                 which a metal image's init sets; none: 0)\n"
    "  KYTHIRA_S3_METAL_LISTEN        metal's host link on a metadata node,\n"
    "                                 host:port (none); internal TLS material\n"
    "  KYTHIRA_S3_METAL_TLS_CA        the CA metal's node certificates chain to\n"
    "  KYTHIRA_S3_WORKER_INTERVAL_SECONDS  how often each worker runs (60)\n"
    "  KYTHIRA_S3_SWEEP_GRACE_SECONDS      unreferenced chunk grace (3600)\n"
    "  KYTHIRA_S3_DRAIN_SECONDS            on stop, how long requests in flight\n"
    "                                      have to be answered (45)\n";

namespace node_config_detail {

[[nodiscard]] inline auto split(std::string_view text, char sep) -> std::vector<std::string> {
    std::vector<std::string> out;
    while (!text.empty()) {
        const auto at = text.find(sep);
        auto part = text.substr(0, at);
        while (!part.empty() && part.front() == ' ') {
            part.remove_prefix(1);
        }
        while (!part.empty() && part.back() == ' ') {
            part.remove_suffix(1);
        }
        if (!part.empty()) {
            out.emplace_back(part);
        }
        text = at == std::string_view::npos ? std::string_view{} : text.substr(at + 1);
    }
    return out;
}

[[nodiscard]] inline auto parse_listen(std::string_view text) -> std::optional<listen_address> {
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    listen_address out;
    out.bind = std::string(text.substr(0, colon));
    if (out.bind.size() > 2 && out.bind.front() == '[' && out.bind.back() == ']') {
        out.bind = out.bind.substr(1, out.bind.size() - 2);
    }
    const auto port = text.substr(colon + 1);
    unsigned value = 0;
    const auto [p, ec] = std::from_chars(port.data(), port.data() + port.size(), value);
    if (ec != std::errc{} || p != port.data() + port.size() || value > 65535) {
        return std::nullopt;
    }
    out.port = static_cast<std::uint16_t>(value);
    return out;
}

[[nodiscard]] inline auto parse_count(std::string_view text) -> std::optional<std::uint64_t> {
    std::uint64_t value = 0;
    const auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || ec != std::errc{} || p != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

[[nodiscard]] inline auto truthy(const std::optional<std::string>& v) -> bool {
    return v && (*v == "1" || *v == "true" || *v == "yes");
}

[[nodiscard]] inline auto read_file(const std::string& path) -> std::optional<std::string> {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    std::ostringstream text;
    text << in.rdbuf();
    return text.str();
}

[[nodiscard]] inline auto is_url(std::string_view u) -> bool {
    return u.starts_with("https://") || u.starts_with("http://");
}

/// `id=https://host:port,...` into `out`, refusing a repeated id.
[[nodiscard]] inline auto read_endpoints(std::string_view name, std::string_view text,
                                         std::vector<std::pair<std::string, std::string>>& out)
    -> std::optional<std::string> {
    for (const auto& item : split(text, ',')) {
        const auto eq = item.find('=');
        if (eq == std::string::npos || eq == 0 || !is_url(item.substr(eq + 1))) {
            return std::string(name) + ": expected id=https://host:port, got '" + item + "'";
        }
        const auto id = item.substr(0, eq);
        if (std::any_of(out.begin(), out.end(), [&](const auto& e) { return e.first == id; })) {
            return std::string(name) + ": " + id + " is named twice";
        }
        out.emplace_back(id, item.substr(eq + 1));
    }
    return std::nullopt;
}

/// The blob pool settings (task 18) into `c.placement` and
/// `c.blob_endpoints`.
template<typename Get>
[[nodiscard]] auto read_placement(const Get& get, node_config& c) -> std::optional<std::string> {
    if (auto v = get("KYTHIRA_S3_BLOB_ENDPOINTS")) {
        if (auto why = read_endpoints("KYTHIRA_S3_BLOB_ENDPOINTS", *v, c.blob_endpoints)) {
            return why;
        }
    }
    const auto rule = get("KYTHIRA_S3_PLACEMENT");
    const auto pool = get("KYTHIRA_S3_BLOB_POOL");
    const auto copies = get("KYTHIRA_S3_BLOB_COPIES");
    const auto quorum = get("KYTHIRA_S3_BLOB_WRITE_QUORUM");
    if (!rule) {
        if (pool || copies || quorum) {
            return std::string(
                "KYTHIRA_S3_BLOB_POOL, KYTHIRA_S3_BLOB_COPIES and "
                "KYTHIRA_S3_BLOB_WRITE_QUORUM go with KYTHIRA_S3_PLACEMENT=pool");
        }
        return std::nullopt;
    }
    placement_map m;
    if (*rule == "co_located") {
        if (pool || copies || quorum) {
            return std::string("KYTHIRA_S3_PLACEMENT=co_located takes no blob pool settings");
        }
        c.placement = m;
        return std::nullopt;
    }
    if (*rule != "pool") {
        return "KYTHIRA_S3_PLACEMENT: expected pool or co_located, got '" + *rule + "'";
    }
    m.rule = placement_rule::rendezvous;
    if (pool) {
        std::string why;
        auto nodes = parse_blob_pool(*pool, why);
        if (!nodes) {
            return "KYTHIRA_S3_BLOB_POOL: " + why;
        }
        m.nodes = std::move(*nodes);
    }
    for (const auto& [name, value, field] :
         {std::tuple<std::string_view, const std::optional<std::string>&, std::uint32_t*>{
              "KYTHIRA_S3_BLOB_COPIES", copies, &m.copies},
          {"KYTHIRA_S3_BLOB_WRITE_QUORUM", quorum, &m.write_quorum}}) {
        if (value) {
            const auto n = parse_count(*value);
            if (!n || *n == 0 || *n > 16) {
                return std::string(name) + ": expected 1 to 16";
            }
            *field = static_cast<std::uint32_t>(*n);
        }
    }
    if (!pool) {
        // Only a metadata node sets the map; the node checks below insist.
        c.placement = std::move(m);
        return std::nullopt;
    }
    try {
        validate(m);
    } catch (const std::invalid_argument& e) {
        return std::string("KYTHIRA_S3_PLACEMENT=pool: ") + e.what() +
               " (KYTHIRA_S3_BLOB_POOL, KYTHIRA_S3_BLOB_COPIES, KYTHIRA_S3_BLOB_WRITE_QUORUM)";
    }
    c.placement = std::move(m);
    return std::nullopt;
}

}  // namespace node_config_detail

/// The settings, or the message naming the first one that is wrong.
[[nodiscard]] inline auto node_config_from_env(const env_lookup& env)
    -> std::variant<node_config, std::string> {
    namespace d = node_config_detail;
    node_config c;
    const auto get = [&](std::string_view name) { return env(name); };

    if (auto v = get("KYTHIRA_S3_ROLES")) {
        try {
            c.roles = parse_s3_roles(*v);
        } catch (const std::invalid_argument& e) {
            return std::string("KYTHIRA_S3_ROLES: ") + e.what();
        }
    }
    c.node_id = get("KYTHIRA_S3_NODE_ID").value_or(c.node_id);
    c.cluster = get("KYTHIRA_S3_CLUSTER").value_or(c.cluster);
    if (!layers::valid_identity_part(c.node_id)) {
        return "KYTHIRA_S3_NODE_ID: must be 1-128 letters, digits, '-', '.', '_' or '~'";
    }
    if (!layers::valid_identity_part(c.cluster)) {
        return "KYTHIRA_S3_CLUSTER: must be 1-128 letters, digits, '-', '.', '_' or '~'";
    }
    c.region = get("KYTHIRA_S3_REGION").value_or(c.region);
    c.partition = get("KYTHIRA_S3_PARTITION").value_or(c.partition);

    if (auto v = get("KYTHIRA_S3_LISTEN")) {
        auto a = d::parse_listen(*v);
        if (!a) {
            return "KYTHIRA_S3_LISTEN: expected host:port, got '" + *v + "'";
        }
        c.api = *a;
    }
    c.api_tls.cert = get("KYTHIRA_S3_TLS_CERT").value_or("");
    c.api_tls.key = get("KYTHIRA_S3_TLS_KEY").value_or("");
    c.insecure_plaintext = d::truthy(get("KYTHIRA_S3_INSECURE_PLAINTEXT"));
    if (auto v = get("KYTHIRA_S3_DOMAINS")) {
        c.domains = d::split(*v, ',');
    }
    if (auto v = get("KYTHIRA_S3_MAX_REQUEST_BYTES")) {
        auto n = d::parse_count(*v);
        if (!n || *n == 0) {
            return "KYTHIRA_S3_MAX_REQUEST_BYTES: expected a positive byte count";
        }
        c.max_request_bytes = *n;
    }

    if (auto v = get("KYTHIRA_S3_WEBSITE_LISTEN")) {
        auto a = d::parse_listen(*v);
        if (!a) {
            return "KYTHIRA_S3_WEBSITE_LISTEN: expected host:port, got '" + *v + "'";
        }
        c.website = *a;
    }
    if (auto v = get("KYTHIRA_S3_WEBSITE_DOMAINS")) {
        c.website_domains = d::split(*v, ',');
    }

    if (auto v = get("KYTHIRA_S3_INTERNAL_LISTEN")) {
        auto a = d::parse_listen(*v);
        if (!a) {
            return "KYTHIRA_S3_INTERNAL_LISTEN: expected host:port, got '" + *v + "'";
        }
        c.internal = *a;
    }
    c.internal_tls.cert = get("KYTHIRA_S3_INTERNAL_TLS_CERT").value_or("");
    c.internal_tls.key = get("KYTHIRA_S3_INTERNAL_TLS_KEY").value_or("");
    c.internal_tls.ca = get("KYTHIRA_S3_INTERNAL_TLS_CA").value_or("");

    if (auto v = get("KYTHIRA_S3_FRONT_END_ENDPOINTS")) {
        for (const auto& item : d::split(*v, ',')) {
            const auto eq = item.find('=');
            if (eq == std::string::npos || eq == 0 || !d::is_url(item.substr(eq + 1))) {
                return "KYTHIRA_S3_FRONT_END_ENDPOINTS: expected id=https://host:port, got '" +
                       item + "'";
            }
            const auto id = item.substr(0, eq);
            for (const auto& [seen, url] : c.front_end_endpoints) {
                if (seen == id) {
                    return "KYTHIRA_S3_FRONT_END_ENDPOINTS: front end " + id + " is named twice";
                }
            }
            c.front_end_endpoints.emplace_back(id, item.substr(eq + 1));
        }
    }
    if (auto v = get("KYTHIRA_S3_METADATA_ENDPOINTS")) {
        for (const auto& item : d::split(*v, ',')) {
            const auto eq = item.find('=');
            if (eq == std::string::npos || eq == 0 || !d::is_url(item.substr(eq + 1))) {
                return "KYTHIRA_S3_METADATA_ENDPOINTS: expected id=https://host:port, got '" +
                       item + "'";
            }
            c.metadata_endpoints.emplace_back(item.substr(0, eq), item.substr(eq + 1));
        }
    }
    if (auto v = get("KYTHIRA_S3_RAFT_PEERS")) {
        for (const auto& item : d::split(*v, ',')) {
            const auto eq = item.find('=');
            if (eq == std::string::npos || eq == 0 ||
                !d::parse_listen(std::string_view(item).substr(eq + 1))) {
                return "KYTHIRA_S3_RAFT_PEERS: expected id=host:port, got '" + item + "'";
            }
            c.raft_peers.emplace_back(item.substr(0, eq), item.substr(eq + 1));
        }
        if (c.raft_peers.empty()) {
            return std::string("KYTHIRA_S3_RAFT_PEERS: names no member");
        }
    }
    c.raft_join = d::truthy(get("KYTHIRA_S3_RAFT_JOIN"));
    if (c.raft_join && c.raft_peers.empty()) {
        return std::string(
            "KYTHIRA_S3_RAFT_JOIN: joins the index group named by "
            "KYTHIRA_S3_RAFT_PEERS, which is not set");
    }
    if (auto v = get("KYTHIRA_S3_RAFT_LISTEN")) {
        auto a = d::parse_listen(*v);
        if (!a) {
            return "KYTHIRA_S3_RAFT_LISTEN: expected host:port, got '" + *v + "'";
        }
        c.raft_listen = *a;
    } else {
        for (const auto& [id, addr] : c.raft_peers) {
            if (id == c.node_id) {
                c.raft_listen.port = d::parse_listen(addr)->port;
            }
        }
    }
    if (auto v = get("KYTHIRA_S3_DATA_DIR")) {
        c.data_dir = *v;
    }

    if (auto path = get("KYTHIRA_S3_STATIC_KEYS_FILE")) {
        auto text = d::read_file(*path);
        if (!text) {
            return "KYTHIRA_S3_STATIC_KEYS_FILE: cannot read '" + *path + "'";
        }
        try {
            c.keys = aws_auth::parse_static_keys(*text);
        } catch (const std::invalid_argument& e) {
            return std::string("KYTHIRA_S3_STATIC_KEYS_FILE: ") + e.what();
        }
    }
    c.account_namespaces = d::truthy(get("KYTHIRA_S3_ACCOUNT_NAMESPACES"));
    c.wait_all_copies = d::truthy(get("KYTHIRA_S3_WAIT_ALL_COPIES"));
    for (const char* name : {"KYTHIRA_S3_HOST_ID", "KYTHIRA_METAL_HOST_ID"}) {
        if (auto v = get(name)) {
            auto n = d::parse_count(*v);
            if (!n) {
                return std::string(name) + ": expected a host id, got '" + *v + "'";
            }
            c.host_id = *n;
            break;
        }
    }
    if (auto v = get("KYTHIRA_S3_METAL_LISTEN")) {
        auto a = d::parse_listen(*v);
        if (!a) {
            return "KYTHIRA_S3_METAL_LISTEN: expected host:port, got '" + *v + "'";
        }
        c.metal = *a;
    }
    c.metal_ca = get("KYTHIRA_S3_METAL_TLS_CA").value_or("");
    if (auto path = get("KYTHIRA_S3_SSE_PASSPHRASE_FILE")) {
        auto text = d::read_file(*path);
        if (!text) {
            return "KYTHIRA_S3_SSE_PASSPHRASE_FILE: cannot read '" + *path + "'";
        }
        while (!text->empty() && (text->back() == '\n' || text->back() == '\r')) {
            text->pop_back();
        }
        if (text->empty()) {
            return "KYTHIRA_S3_SSE_PASSPHRASE_FILE: the passphrase is empty";
        }
        c.sse_passphrase = std::move(*text);
    }

    if (auto v = get("KYTHIRA_S3_SERVICE_ENDPOINTS")) {
        for (const auto& item : d::split(*v, ',')) {
            const auto eq = item.find('=');
            const auto service = item.substr(0, eq == std::string::npos ? 0 : eq);
            if (eq == std::string::npos ||
                (service != "kms" && service != "sqs" && service != "sns" && service != "kinesis" &&
                 service != "s3") ||
                !d::is_url(item.substr(eq + 1))) {
                return "KYTHIRA_S3_SERVICE_ENDPOINTS: expected kms|sqs|sns|kinesis|s3=url, got '" +
                       item + "'";
            }
            c.endpoints.by_service[service] = item.substr(eq + 1);
        }
    }
    c.outbound.access_key_id = get("KYTHIRA_S3_OUTBOUND_ACCESS_KEY_ID").value_or("");
    c.outbound.secret_access_key = get("KYTHIRA_S3_OUTBOUND_SECRET_ACCESS_KEY").value_or("");
    c.outbound.session_token = get("KYTHIRA_S3_OUTBOUND_SESSION_TOKEN").value_or("");
    if (c.outbound.access_key_id.empty() != c.outbound.secret_access_key.empty()) {
        return "KYTHIRA_S3_OUTBOUND_ACCESS_KEY_ID and KYTHIRA_S3_OUTBOUND_SECRET_ACCESS_KEY go "
               "together";
    }
    c.outbound_ca = get("KYTHIRA_S3_OUTBOUND_CA").value_or(c.outbound_ca);

    for (const auto& [name, field] : {std::pair<std::string_view, std::chrono::seconds*>{
                                          "KYTHIRA_S3_WORKER_INTERVAL_SECONDS", &c.worker_interval},
                                      {"KYTHIRA_S3_SWEEP_GRACE_SECONDS", &c.sweep_grace},
                                      {"KYTHIRA_S3_DRAIN_SECONDS", &c.drain_timeout}}) {
        if (auto v = get(name)) {
            auto n = d::parse_count(*v);
            if (!n || *n == 0) {
                return std::string(name) + ": expected a positive number of seconds";
            }
            *field = std::chrono::seconds(*n);
        }
    }

    if (auto why = d::read_placement(get, c)) {
        return *why;
    }

    // What the settings add up to.
    const bool gateway = c.roles.has(role::gateway);
    const bool front = c.roles.has(role::front_end);
    const bool meta = c.roles.has(role::data);
    const bool pool = c.placement && c.placement->rule == placement_rule::rendezvous;
    if (auto why = check_layout({c.roles, !c.metadata_endpoints.empty(),
                                 pool ? placement_rule::rendezvous : placement_rule::co_located,
                                 !c.front_end_endpoints.empty()})) {
        return "KYTHIRA_S3_ROLES=" + s3_roles_string(c.roles) + ": " + *why;
    }
    if (c.raft()) {
        if (!meta) {
            return std::string("KYTHIRA_S3_RAFT_PEERS: only metadata nodes run the index group");
        }
        std::vector<std::string> ids;
        for (const auto& [id, addr] : c.raft_peers) {
            if (std::find(ids.begin(), ids.end(), id) != ids.end()) {
                return "KYTHIRA_S3_RAFT_PEERS: member " + id + " is named twice";
            }
            ids.push_back(id);
            const bool has_url =
                std::any_of(c.metadata_endpoints.begin(), c.metadata_endpoints.end(),
                            [&](const auto& e) { return e.first == id; });
            if (!has_url) {
                return "KYTHIRA_S3_METADATA_ENDPOINTS: has no internal listener for member " + id +
                       " of KYTHIRA_S3_RAFT_PEERS (members forward to their leader there)";
            }
        }
        if (std::find(ids.begin(), ids.end(), c.node_id) == ids.end()) {
            return "KYTHIRA_S3_RAFT_PEERS must include this node's own id " + c.node_id;
        }
        for (const auto& [id, url] : c.metadata_endpoints) {
            if (std::find(ids.begin(), ids.end(), id) == ids.end()) {
                return "KYTHIRA_S3_METADATA_ENDPOINTS: " + id +
                       " is not a member in KYTHIRA_S3_RAFT_PEERS; a Raft member's endpoints are "
                       "the group's members";
            }
        }
        if (!c.internal) {
            return std::string(
                "KYTHIRA_S3_INTERNAL_LISTEN: the index group's members reach each other on the "
                "internal listener");
        }
    } else if (meta && !c.metadata_endpoints.empty()) {
        return "KYTHIRA_S3_METADATA_ENDPOINTS: a metadata node without KYTHIRA_S3_RAFT_PEERS "
               "holds its own index group alone; set KYTHIRA_S3_RAFT_PEERS to run it with other "
               "metadata nodes";
    }
    if (!c.front_end_endpoints.empty() && !gateway) {
        return std::string(
            "KYTHIRA_S3_FRONT_END_ENDPOINTS: only a gateway hands calls to front ends");
    }
    if (gateway && !c.insecure_plaintext && (c.api_tls.cert.empty() || c.api_tls.key.empty())) {
        return "KYTHIRA_S3_TLS_CERT and KYTHIRA_S3_TLS_KEY are required (or "
               "KYTHIRA_S3_INSECURE_PLAINTEXT=1, for tests only)";
    }
    if ((gateway || front) && c.keys.empty()) {
        return "KYTHIRA_S3_STATIC_KEYS_FILE: the gateway and the front end need at least one "
               "access key";
    }
    if (c.website && !gateway) {
        return "KYTHIRA_S3_WEBSITE_LISTEN: the website endpoint is served by the gateway";
    }
    if (c.website && c.website_domains.empty()) {
        return "KYTHIRA_S3_WEBSITE_DOMAINS: the website listener needs at least one domain";
    }
    if (pool && meta && c.placement->nodes.empty()) {
        return std::string(
            "KYTHIRA_S3_BLOB_POOL: a metadata node with KYTHIRA_S3_PLACEMENT=pool "
            "names the pool's blob nodes");
    }
    if (pool && meta) {
        for (const auto& n : c.placement->nodes) {
            const bool here = n.id == c.node_id && c.roles.has(role::segments);
            const bool reached = std::any_of(c.blob_endpoints.begin(), c.blob_endpoints.end(),
                                             [&](const auto& e) { return e.first == n.id; });
            if (!here && !reached) {
                return "KYTHIRA_S3_BLOB_ENDPOINTS: has no internal listener for blob node " + n.id +
                       " of KYTHIRA_S3_BLOB_POOL";
            }
        }
    }
    const bool needs_internal_tls = c.internal.has_value() || !c.metadata_endpoints.empty() ||
                                    !c.front_end_endpoints.empty() || !c.blob_endpoints.empty();
    if (needs_internal_tls &&
        (c.internal_tls.cert.empty() || c.internal_tls.key.empty() || c.internal_tls.ca.empty())) {
        return "KYTHIRA_S3_INTERNAL_TLS_CERT, KYTHIRA_S3_INTERNAL_TLS_KEY and "
               "KYTHIRA_S3_INTERNAL_TLS_CA are required for internal calls, which are "
               "authenticated by layer identity";
    }
    if (!gateway && !c.internal) {
        return "KYTHIRA_S3_INTERNAL_LISTEN: a node without the gateway serves only internal "
               "calls, so it needs the internal listener";
    }
    if (c.metal && !meta) {
        return "KYTHIRA_S3_METAL_LISTEN: metal's host link is served by a metadata node";
    }
    if (c.metal &&
        (c.metal_ca.empty() || c.internal_tls.cert.empty() || c.internal_tls.key.empty())) {
        return "KYTHIRA_S3_METAL_LISTEN: needs KYTHIRA_S3_METAL_TLS_CA and the internal "
               "listener's certificate and key";
    }
    return c;
}

}  // namespace kythira::s3
