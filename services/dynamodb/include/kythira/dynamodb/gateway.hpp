// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file gateway.hpp
/// @brief What `dynamodb_gateway_node` runs: configuration from the
///        environment, and the front end and handlers served over the core
///        HTTPS server (`.kiro/specs/dynamodb-compatible-api/` task 7).
///
/// `gateway<Backend>` owns no storage: it takes a backend, builds the
/// static-key authorizer, the front end and the handlers on it, and serves
/// them through `raft/beast_https_server.hpp`, the Beast host the IAM and
/// ledger daemons use. `GET /` answers as AWS does,
/// `healthy: dynamodb.<region>.amazonaws.com `, which SDK and load-balancer
/// health checks expect.
///
/// The backend is the daemon's choice: `local_backend` on `memory_kv_engine`
/// (one node, no Raft, nothing kept across a restart, like DynamoDB Local's
/// `-inMemory`), or `raft_backend` on a cluster. A gateway over a
/// `raft_backend` also serves the forward endpoint peers send ops to.
///
/// ## Environment
///
/// | Variable | Default | Meaning |
/// |---|---|---|
/// | `KYTHIRA_DYNAMODB_BIND` | `0.0.0.0` | address to listen on, or `*` |
/// | `KYTHIRA_DYNAMODB_PORT` | `8000` | port; 0 picks a free one |
/// | `KYTHIRA_DYNAMODB_TLS_CERT`, `_TLS_KEY` | | PEM chain and key; required unless plaintext |
/// | `KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT` | `0` | `1` serves plain HTTP (tests; warns) |
/// | `KYTHIRA_DYNAMODB_REGION` | `us-east-1` | region in ARNs and the SigV4 scope |
/// | `KYTHIRA_DYNAMODB_PARTITION` | `aws` | partition in ARNs |
/// | `KYTHIRA_DYNAMODB_ADVERTISED_ENDPOINT` | `localhost:<port>` | what `DescribeEndpoints` says |
/// | `KYTHIRA_DYNAMODB_STATIC_KEYS_FILE` | | access keys, one per line (below) |
/// | `KYTHIRA_DYNAMODB_STATIC_KEYS` | | the same, `,`-separated, for tests |
/// | `KYTHIRA_DYNAMODB_ACCOUNT_ID` | the keys' account | the account that owns the tables;
/// required when the keys name more than one |
/// | `KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT` | `80000:80000` | provisioned read:write units an
/// account's tables may add up to |
/// | `KYTHIRA_DYNAMODB_ACCOUNT_LIMITS` | | `account=read:write,...`: raised (or lowered) limits |
/// | `KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT` | `2500:500` | tables an account may have, and
/// have creating, updating or deleting at once |
/// | `KYTHIRA_DYNAMODB_TABLE_LIMITS` | | `account=tables:operations,...` per account |
/// | `KYTHIRA_DYNAMODB_AUTH` | `static` | `static` keys, Kythira `iam` (the `KYTHIRA_IAM_*`
/// replica, in builds with it), or `both`; an access key id both know is refused | |
/// `KYTHIRA_DYNAMODB_NAMESPACES` | `off` | `on` gives each account its own tables; tables made
/// before belong to `ACCOUNT_ID`. Cannot be turned off again |
/// | `KYTHIRA_DYNAMODB_DATA_DIR` | | the disk guard's directory, and the database's |
/// | `KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES` | 1 GiB | free space below which writes are refused |
/// | `KYTHIRA_DYNAMODB_MAX_CONNECTIONS` | 256 | concurrent API connections, each on its own thread
/// | | `KYTHIRA_DYNAMODB_ENGINE` | `memory` | `memory`, or `rocksdb` (needs `PEERS`, `DATA_DIR`) |
/// | `KYTHIRA_DYNAMODB_NODE_ID` | | this node's id, with `PEERS` |
/// | `KYTHIRA_DYNAMODB_PEERS` | | `id=http://host:port,...`: every voter's Raft address |
/// | `KYTHIRA_DYNAMODB_VOTERS` | `PEERS` | `id,...`: the founding voters (a data node outside
/// joins) | | `KYTHIRA_DYNAMODB_DISCARD_REPLICAS` | `0` | `1`: start without `data` and delete held
/// replicas | | `KYTHIRA_DYNAMODB_RAFT_BIND`, `_RAFT_PORT` | `0.0.0.0`, `7000` | the Raft listener
/// | | `KYTHIRA_DYNAMODB_PEER_GATEWAYS` | | `id=host:port,...`: every other voter's gateway | |
/// `KYTHIRA_DYNAMODB_FORWARD_SECRET` | | the secret gateways forward with (16+ chars) | |
/// `KYTHIRA_DYNAMODB_FORWARD_CA` | system roots | PEM bundle peers' certificates chain to | |
/// `KYTHIRA_DYNAMODB_LOG_LEVEL` | `info` | the Raft groups' log level, `trace` to `critical` | |
/// `KYTHIRA_DYNAMODB_COMPAT` | AWS's | `switch=value,...`: the cluster's compatibility profile,
/// e.g. `throttling=off` |
/// | `KYTHIRA_DYNAMODB_BACKUP_DIR` | | directory backups live in (shared by a cluster's nodes) |
/// | `KYTHIRA_DYNAMODB_BACKUP_S3_BUCKET` | | S3 bucket backups live in (builds with the AWS SDK) |
/// | `KYTHIRA_DYNAMODB_BACKUP_S3_PREFIX`, `_REGION`, `_ENDPOINT` | | key prefix, region, endpoint |
/// | `KYTHIRA_DYNAMODB_BUCKET_DIR` | `<backup dir>/buckets` | export and import buckets, one
/// directory each |
/// | `KYTHIRA_DYNAMODB_REPLICA_PEERS` | | `region=https://host:port,...`: global tables' peer
/// regions |
/// | `KYTHIRA_DYNAMODB_REPLICA_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY` | | the keys peers know
/// this cluster's replicator by (required with `REPLICA_PEERS`) |
/// | `KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE` | | `account:access_key_id:secret` per
/// line: with per-account tables, the replication principal of each account whose global
/// tables it lists (`_ACCOUNT_KEYS`: the same, `,`-separated) |
/// | `KYTHIRA_DYNAMODB_REPLICA_CA` | system roots | PEM bundle peers' certificates chain to |
/// | `KYTHIRA_DYNAMODB_STRONG_NODE_ID` | | this node's id in the strong host |
/// | `KYTHIRA_DYNAMODB_STRONG_PEERS` | | `id=region@http://host:port,...`: every strong voter |
/// | `KYTHIRA_DYNAMODB_STRONG_RAFT_BIND`, `_RAFT_PORT` | `0.0.0.0`, `7001` | the strong listener |
/// | `KYTHIRA_DYNAMODB_STRONG_GATEWAYS` | | `id=host:port,...`: other voters' gateways |
/// | `KYTHIRA_DYNAMODB_STRONG_SECRET` | | the secret strong voters forward with (16+ chars) |
/// | `KYTHIRA_DYNAMODB_STRONG_HEARTBEAT_MS` | `250` | strong groups' heartbeat |
/// | `KYTHIRA_DYNAMODB_STRONG_ELECTION_MIN_MS`, `_MAX_MS` | `2500`, `5000` | election timeouts |
/// | `KYTHIRA_DYNAMODB_ROLES` | all four | the layers this node runs (below) |
/// | `KYTHIRA_DYNAMODB_DATA_NODES` | | `host:port,...`: data nodes' gateways a front end without
/// the data role asks for routes first |
/// | `KYTHIRA_DYNAMODB_FRONT_ENDS` | the voters | how many front ends share each capacity limit |
/// | `KYTHIRA_DYNAMODB_FRONT_END_NODES` | | `host:port,...`: the front ends a gateway without the
/// front_end role hands its calls to |
/// | `KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS` | `10000` | how long a drain lets requests finish |
/// | `KYTHIRA_DYNAMODB_SEGMENT_NODES` | | `id=host:port[@group],...`: the segment nodes that
/// hold data nodes' change log volumes |
/// | `KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS` | `60000` | how long a segment node may stay
/// silent before its volumes move (at least 1000) |
///
/// `KYTHIRA_DYNAMODB_ROLES` (.kiro/specs/dynamodb-independent-layers/
/// task 1) is a `,`-separated subset of `gateway`, `front_end`, `data` and
/// `segments`. Unset, a node runs all four, exactly as before. `data`
/// with `segments` keeps the change log in its own data directory; `data`
/// without it keeps the change log in a volume on a segment node in
/// `KYTHIRA_DYNAMODB_SEGMENT_NODES` (task 6), and `segments` alone is such
/// a segment node: listed there under its `KYTHIRA_DYNAMODB_NODE_ID`, it
/// holds the volumes placed on it in its data directory and serves them on
/// `POST /_kythira/dynamodb/v1/volume`, signed with the forward secret, and
/// nothing else. With `data`, the node is a Raft voter that runs the
/// leader-side workers and takes ops forwarded from the other nodes. Without
/// it, the node holds no replica: no `PEERS`, and a front end learns the
/// routes from the data nodes in `KYTHIRA_DYNAMODB_DATA_NODES` and sends
/// each op to its group's leader over the forward channel
/// (`remote_backend.hpp`, task 4), so it needs
/// `KYTHIRA_DYNAMODB_FORWARD_SECRET`. The client roles (task 5) combine
/// freely: `gateway` and `front_end` together serve clients as before;
/// `gateway` without `front_end` verifies each request and hands it to a
/// front end in `KYTHIRA_DYNAMODB_FRONT_END_NODES`
/// (`front_end_handoff.hpp`; a gateway alone is a `gateway_relay`, which
/// keeps nothing); `front_end` without `gateway` serves only gateways'
/// handoffs; neither answers clients 404. Every other combination stops
/// the node at start, naming the part it lacks. The set shows on `GET /`
/// as the `x-kythira-roles` header, and in kythira_node's `/healthz` and
/// `/metrics`.
///
/// Every node drains on `POST /_kythira/dynamodb/v1/drain` (signed with
/// the forward secret) or on shutdown: `GET /` answers 503, the listener
/// stops accepting, answers close their connections, handoffs are answered
/// as not executed, and requests in flight get
/// `KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS` to finish. With a layer route guard
/// (`set_layer_guard`, `route_guard_options_for`) the internal routes take
/// only callers whose layer identity holds a role the route allows, and the
/// forward secret counts as the data role alone (Requirement 8).
///
/// Each front end admits `1 / KYTHIRA_DYNAMODB_FRONT_ENDS` of every
/// capacity limit (one over the voters when unset, as before), so the
/// limits hold exactly when clients spread requests over the gateways and
/// are stricter when they do not. Set it to the same count on every node
/// that serves clients, voters included. Data nodes answer routes with
/// each voter's `PEER_GATEWAYS` address; list a node's own gateway there
/// too, or its `ADVERTISED_ENDPOINT` names it.
///
/// Without a backup store a single node keeps backups in memory, and a
/// cluster refuses `CreateBackup` (`backup.hpp`) and
/// `UpdateContinuousBackups` (`pitr.hpp`). Point-in-time recovery archives
/// to the same store, and export, import and bulk put jobs keep their
/// records there (`export_import.hpp`, `bulk_put.hpp`).
///
/// The S3 buckets these jobs name are directories under
/// `KYTHIRA_DYNAMODB_BUCKET_DIR`, else under `<backup dir>/buckets`, else,
/// with an S3 backup store, the S3 buckets of those names on its endpoint;
/// a single node on the memory engine keeps them in memory.
///
/// Global tables (`global_tables.hpp`) replicate to the regions
/// `KYTHIRA_DYNAMODB_REPLICA_PEERS` names, each another Kythira cluster
/// whose `KYTHIRA_DYNAMODB_REGION` is that region and whose keys include
/// the replication principal's. Every node of a cluster should have the
/// same peers: the replicator runs wherever the catalog leads.
///
/// Without `PEERS` the daemon is one node on `local_backend`, with no Raft.
/// With it, the node joins a Raft cluster on `raft_backend` (one `PEERS`
/// entry is a one-node cluster), and forwards each request to the group
/// leader's gateway (`forward_link.hpp`).
///
/// A key is `access-key-id:secret:account:name:role`, with role `read-only`,
/// `read-write` or `admin`. Blank lines and lines starting with `#` are
/// skipped. At least one key is required: the gateway never serves
/// unauthenticated requests.

#include <kythira/dynamodb/backend.hpp>
#include <kythira/dynamodb/backup.hpp>
#include <kythira/dynamodb/bulk_put.hpp>
#include <kythira/dynamodb/export_import.hpp>
#include <kythira/dynamodb/pitr.hpp>
#include <kythira/dynamodb/batch_api.hpp>
#include <kythira/dynamodb/compat_profile.hpp>
#include <kythira/dynamodb/data_workers.hpp>
#include <kythira/dynamodb/disk_guard.hpp>
#include <kythira/dynamodb/dynamodb_actions.hpp>
#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/front_end.hpp>
#include <kythira/dynamodb/front_end_handoff.hpp>
#include <kythira/dynamodb/global_tables.hpp>
#include <kythira/dynamodb/insights_api.hpp>
#include <kythira/dynamodb/vector_search.hpp>
#include <kythira/dynamodb/item_api.hpp>
#include <kythira/dynamodb/partiql.hpp>
#include <kythira/dynamodb/query_api.hpp>
#include <kythira/dynamodb/resource_policy.hpp>
#include <kythira/dynamodb/kinesis_destination.hpp>
#include <kythira/dynamodb/streams.hpp>
#include <kythira/dynamodb/strong_tables.hpp>
#include <kythira/dynamodb/table_api.hpp>
#include <kythira/dynamodb/table_key_refresh.hpp>
#include <kythira/dynamodb/table_keys.hpp>
#include <kythira/dynamodb/ttl.hpp>
#include <kythira/dynamodb/txn_api.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/layer_identity.hpp>
#include <raft/layer_roles.hpp>
#include <raft/logger.hpp>
#include <raft/segment_volume_placement.hpp>
#include <raft/static_key_authorizer.hpp>
#include <raft/static_or_iam_authorizer.hpp>

#include <boost/beast/http.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <concepts>
#include <condition_variable>
#include <cstdint>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::dynamodb {

/// `KYTHIRA_DYNAMODB_AUTH` and IAM's side of it (static_or_iam_authorizer.hpp).
using aws_auth::auth_mode;
using aws_auth::iam_hooks;

/// A Raft cluster of gateways. Empty `peers` means one node with no Raft
/// (`local_backend`).
struct cluster_config {
    /// This node's id, as text (numeric or composite by the build's
    /// `KYTHIRA_NODE_ID_KIND`; the daemon parses it).
    std::string node_id;
    /// Every voter, this node included: id text to Raft URL
    /// (`http://host:port`).
    std::map<std::string, std::string> peers;
    /// The voters every group was created with (`KYTHIRA_DYNAMODB_VOTERS`,
    /// .kiro/specs/dynamodb-independent-layers/ task 7), sorted; empty is
    /// every peer. A data node outside them joins: it creates no group and
    /// takes replicas only as an evacuation adds it. Their count is the
    /// replication factor an evacuation keeps, and each one's position is
    /// its split id range, so the list never changes once the cluster has
    /// formed.
    std::vector<std::string> voters;
    /// `KYTHIRA_DYNAMODB_DISCARD_REPLICAS`: start without the data role
    /// even though replicas are held here, deleting them.
    bool discard_replicas = false;
    /// The segment layer (`KYTHIRA_DYNAMODB_SEGMENT_NODES`,
    /// .kiro/specs/dynamodb-independent-layers/ task 6): where a data node
    /// without the `segments` role keeps its change log, in one volume on
    /// one of these, and which a segment node finds itself in.
    std::vector<kythira::segment_node_info> segment_nodes;
    /// How long a segment node may stay silent before the catalog leader
    /// moves the volumes on it (`KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS`).
    std::chrono::milliseconds volume_replace_after{60000};
    std::string raft_bind = "0.0.0.0";
    std::uint16_t raft_port = 7000;
    /// Every other voter's gateway listener, for forwarded ops (and this
    /// node's own, when listed, which routes name it by).
    std::map<std::string, forward_peer> peer_gateways;
    std::string forward_secret;
    /// A front end without the data role: the data nodes' gateways it asks
    /// for routes first (.kiro/specs/dynamodb-independent-layers/ task 4).
    std::vector<forward_peer> data_nodes;
    /// How many front ends share each capacity limit; 0 is the voters.
    std::size_t front_ends = 0;
    /// A gateway without the front_end role: the front ends' listeners it
    /// hands authenticated calls to (task 5, `front_end_handoff.hpp`).
    std::vector<forward_peer> front_end_nodes;
    /// How long a drain lets requests in flight finish.
    std::chrono::milliseconds drain_timeout{10000};
    /// PEM bundle the peers' gateway certificates chain to; empty uses the
    /// system's.
    std::string forward_ca_path;
    /// Automatic splits (task 24): a group's leader splits it once it holds
    /// this many bytes, or this many keys; 0 turns that measure off, and
    /// both 0 turns automatic splits off. The defaults are the host's.
    std::uint64_t split_bytes = k_default_split_bytes;
    std::uint64_t split_keys = k_default_split_keys;
    /// The least time between two splits of one group.
    std::chrono::milliseconds split_interval{std::chrono::hours{1}};

    static constexpr std::uint64_t k_default_split_bytes = 96ULL * 1024 * 1024;
    static constexpr std::uint64_t k_default_split_keys = 960'000;

    [[nodiscard]] auto enabled() const -> bool { return !peers.empty(); }
    /// The founding voters: `voters`, or every peer.
    [[nodiscard]] auto founding_voters() const -> std::vector<std::string> {
        if (!voters.empty()) {
            return voters;
        }
        std::vector<std::string> out;
        for (const auto& [id, url] : peers) {
            out.push_back(id);
        }
        return out;
    }
    /// Whether this node is outside the founding voters.
    [[nodiscard]] auto outside_voters() const -> bool {
        const auto v = founding_voters();
        return std::find(v.begin(), v.end(), node_id) == v.end();
    }
    /// Each front end's share of a capacity limit (Requirement 5.2).
    [[nodiscard]] auto capacity_share() const -> double {
        const auto n =
            front_ends != 0 ? front_ends : std::max<std::size_t>(founding_voters().size(), 1);
        return 1.0 / static_cast<double>(n);
    }
    [[nodiscard]] auto splits_enabled() const -> bool {
        return split_bytes != 0 || split_keys != 0;
    }
};

/// One voter of the strong host (task 27): its region and Raft URL.
struct strong_peer {
    std::string region;
    std::string url;
};

/// The strong host (task 27, design.md "Multi-region strong
/// consistency"): a second multi-raft host whose groups have the same
/// number of voters in each of three regions, for tables made strong.
/// Empty `peers` means no strong host.
struct strong_config {
    /// This node's id in the strong host, unique across the three regions.
    std::string node_id;
    /// Every strong voter of the three regions, this node included.
    std::map<std::string, strong_peer> peers;
    std::string raft_bind = "0.0.0.0";
    std::uint16_t raft_port = 7001;
    /// Every other strong voter's gateway, for ops forwarded to a strong
    /// group's leader, which may be in another region.
    std::map<std::string, forward_peer> gateways;
    /// The secret every strong voter of the three regions forwards with.
    std::string forward_secret;
    /// Raft timings for a wide-area network.
    std::chrono::milliseconds heartbeat{250};
    std::chrono::milliseconds election_min{2500};
    std::chrono::milliseconds election_max{5000};

    static constexpr std::size_t k_regions = 3;

    [[nodiscard]] auto enabled() const -> bool { return !peers.empty(); }
    /// The regions, sorted.
    [[nodiscard]] auto regions() const -> std::vector<std::string> {
        std::vector<std::string> out;
        for (const auto& [id, p] : peers) {
            if (std::find(out.begin(), out.end(), p.region) == out.end()) {
                out.push_back(p.region);
            }
        }
        std::sort(out.begin(), out.end());
        return out;
    }
    /// The voters in `region`.
    [[nodiscard]] auto voters_in(std::string_view region) const -> std::vector<std::string> {
        std::vector<std::string> out;
        for (const auto& [id, p] : peers) {
            if (p.region == region) {
                out.push_back(id);
            }
        }
        return out;
    }
};

struct gateway_config {
    https::server_config http{};
    front_end_config front{};
    std::vector<aws_auth::static_key> keys;
    /// Per-account table names (task 28): each account has its own tables,
    /// and `front.account` names the account that tables made before the
    /// switch move to. Once a catalog has them they cannot be turned off.
    bool namespaces = false;
    /// `KYTHIRA_DYNAMODB_AUTH` (task 28): static keys (the default), IAM,
    /// or both. IAM comes from the daemon as `iam`, built only with
    /// `CONFIG_DYNAMODB_GATEWAY_IAM`.
    auth_mode auth = auth_mode::static_keys;
    std::optional<iam_hooks> iam;
    /// Empty: no disk guard.
    std::string data_dir;
    std::uint64_t disk_floor_bytes = disk_guard::k_default_floor_bytes;
    /// `memory`, or `rocksdb` (a Raft cluster's database under the data
    /// directory).
    std::string engine = "memory";
    /// The Raft groups' log level on a cluster.
    kythira::log_level log_level = kythira::log_level::info;
    /// The cluster's compatibility switches (Requirement 3); tables' tags
    /// override them.
    dynamo_compat_profile compat{};
    cluster_config cluster;
    /// The strong host (task 27); off unless `KYTHIRA_DYNAMODB_STRONG_PEERS`
    /// is set.
    strong_config strong;
    /// Where Kinesis streaming destinations publish (task 17); unset is
    /// `kinesis_sink_from_env()`.
    kinesis_sink kinesis{};
    /// Where backups live (task 18): `backups` when set, else a directory
    /// store over `backup_dir`, else none. The S3 settings are read here
    /// and turned into `backups` by the daemon, the one place that links
    /// the AWS SDK.
    std::shared_ptr<backup_store> backups;
    std::string backup_dir;
    std::string backup_s3_bucket;
    std::string backup_s3_prefix;
    std::string backup_s3_region;
    std::string backup_s3_endpoint;
    /// Export and import buckets (task 20): `buckets` when set, else
    /// directories under `bucket_dir`, else under `<backup_dir>/buckets`,
    /// else none. The daemon sets `buckets` for S3 and for memory.
    bucket_resolver buckets;
    std::string bucket_dir;
    /// Global tables' peer regions (task 22): `peers` when set (tests link
    /// clusters in-process), else one HTTP link per `replica_peers` entry.
    std::shared_ptr<peer_set> peers;
    std::vector<replication_peer_config> replica_peers;
    /// Encryption at rest (KMS task 16): the settings as read, and the key
    /// provider and how tables use it, which the daemon makes from them
    /// (`table_key_providers.hpp`); none: no table is encrypted.
    encryption_settings kms{};
    table_key_config encryption{};
    /// The table keys this node's replicas seal and open item values with
    /// (`item_sealing.hpp`), shared with the hosts' item groups; the
    /// gateway keeps it filled (`table_key_refresh.hpp`). None: sealed
    /// tables cannot be served here.
    std::shared_ptr<table_key_ring> key_ring{};
    /// How long a table's key may fail to open on the catalog leader
    /// before the table goes INACCESSIBLE_ENCRYPTION_CREDENTIALS.
    std::uint64_t kms_inaccessible_after_ms = 600'000;
    /// `KYTHIRA_DYNAMODB_ROLES`: the layers this node runs; all four unless
    /// set.
    kythira::layers::role_set roles = kythira::layers::role_set::all();
};

/// Reads one environment variable; empty optional when unset.
using env_lookup = std::function<std::optional<std::string>(std::string_view)>;

namespace gateway_detail {

[[nodiscard]] inline auto trim(std::string_view s) -> std::string_view {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

[[nodiscard]] inline auto split(std::string_view s, char sep) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    for (;;) {
        const auto at = s.find(sep);
        out.push_back(s.substr(0, at));
        if (at == std::string_view::npos) {
            return out;
        }
        s.remove_prefix(at + 1);
    }
}

template<typename T> [[nodiscard]] auto number(std::string_view s) -> std::optional<T> {
    T v{};
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

}  // namespace gateway_detail

/// Parses one key, `id:secret:account:name:role`. The secret may not hold a
/// `:`, which AWS-style secrets never do. Returns the error text on failure.
[[nodiscard]] inline auto parse_static_key(std::string_view line)
    -> std::variant<aws_auth::static_key, std::string> {
    const auto parts = gateway_detail::split(line, ':');
    if (parts.size() != 5) {
        return std::string(
            "a key needs five ':'-separated fields "
            "(access-key-id:secret:account:name:role)");
    }
    aws_auth::static_key k;
    k.access_key_id = std::string(parts[0]);
    k.secret = std::string(parts[1]);
    k.account = std::string(parts[2]);
    k.name = std::string(parts[3]);
    const auto role = parts[4];
    if (role == "read-only") {
        k.role = aws_auth::static_role::read_only;
    } else if (role == "read-write") {
        k.role = aws_auth::static_role::read_write;
    } else if (role == "admin") {
        k.role = aws_auth::static_role::admin;
    } else {
        return "unknown role '" + std::string(role) + "' (read-only, read-write or admin)";
    }
    if (k.access_key_id.empty() || k.secret.empty() || k.account.empty() || k.name.empty()) {
        return std::string("a key's id, secret, account and name must not be empty");
    }
    return k;
}

/// Parses a key list: one key per line, or per `,` when `sep` is `,`.
/// Blank entries and `#` comments are skipped. Error text names the entry
/// by its 1-based number and never echoes the secret.
[[nodiscard]] inline auto parse_static_keys(std::string_view text, char sep)
    -> std::variant<std::vector<aws_auth::static_key>, std::string> {
    std::vector<aws_auth::static_key> out;
    std::size_t n = 0;
    for (const auto raw : gateway_detail::split(text, sep)) {
        ++n;
        const auto entry = gateway_detail::trim(raw);
        if (entry.empty() || entry.front() == '#') {
            continue;
        }
        auto k = parse_static_key(entry);
        if (auto* e = std::get_if<std::string>(&k)) {
            return "static key " + std::to_string(n) + ": " + *e;
        }
        out.push_back(std::move(std::get<aws_auth::static_key>(k)));
    }
    return out;
}

/// The environment variables `gateway_config_from_env` reads, for
/// `--help`.
inline constexpr std::string_view k_gateway_env_help =
    "  KYTHIRA_DYNAMODB_BIND                 address to listen on (0.0.0.0)\n"
    "  KYTHIRA_DYNAMODB_PORT                 port (8000; 0 picks a free one)\n"
    "  KYTHIRA_DYNAMODB_TLS_CERT             PEM certificate chain, leaf first\n"
    "  KYTHIRA_DYNAMODB_TLS_KEY              PEM private key\n"
    "  KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT   1 serves plain HTTP (tests only)\n"
    "  KYTHIRA_DYNAMODB_REGION               region (us-east-1)\n"
    "  KYTHIRA_DYNAMODB_PARTITION            ARN partition (aws)\n"
    "  KYTHIRA_DYNAMODB_ADVERTISED_ENDPOINT  host:port DescribeEndpoints answers\n"
    "  KYTHIRA_DYNAMODB_STATIC_KEYS_FILE     access keys, one per line:\n"
    "                                        id:secret:account:name:role\n"
    "  KYTHIRA_DYNAMODB_STATIC_KEYS          the same, ','-separated\n"
    "  KYTHIRA_DYNAMODB_ACCOUNT_ID           account that owns the tables (the\n"
    "                                        keys' account; required when they\n"
    "                                        name more than one)\n"
    "  KYTHIRA_DYNAMODB_AUTH                 static, iam or both (static); iam\n"
    "                                        needs a build with IAM and KYTHIRA_IAM_*\n"
    "  KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT read:write provisioned units an\n"
    "                                        account's tables may total\n"
    "                                        (80000:80000)\n"
    "  KYTHIRA_DYNAMODB_ACCOUNT_LIMITS       account=read:write,... per account\n"
    "  KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT  tables:operations an account may have,\n"
    "                                        and have creating, updating or\n"
    "                                        deleting at once (2500:500)\n"
    "  KYTHIRA_DYNAMODB_TABLE_LIMITS         account=tables:operations,... per\n"
    "                                        account\n"
    "  KYTHIRA_DYNAMODB_NAMESPACES           on: each account has its own tables;\n"
    "                                        older ones belong to ACCOUNT_ID.\n"
    "                                        Cannot be undone (off)\n"
    "  KYTHIRA_DYNAMODB_DATA_DIR             directory the disk guard watches\n"
    "  KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES     free-space floor for writes (1 GiB)\n"
    "  KYTHIRA_DYNAMODB_MAX_CONNECTIONS      concurrent API connections, a thread\n"
    "                                        each (256)\n"
    "  KYTHIRA_DYNAMODB_ENGINE               storage engine: memory, or rocksdb\n"
    "                                        (needs PEERS and DATA_DIR) (memory)\n"
    "  KYTHIRA_DYNAMODB_NODE_ID              this node's id (with PEERS)\n"
    "  KYTHIRA_DYNAMODB_PEERS                id=http://host:port,... every voter's\n"
    "                                        Raft address, self included; unset\n"
    "                                        runs one node with no Raft\n"
    "  KYTHIRA_DYNAMODB_VOTERS               id,... the voters the cluster formed\n"
    "                                        with (PEERS); a data node left out\n"
    "                                        joins as an evacuation's target\n"
    "  KYTHIRA_DYNAMODB_DISCARD_REPLICAS     1: start without the data role and\n"
    "                                        delete the replicas held here (0)\n"
    "  KYTHIRA_DYNAMODB_RAFT_BIND            Raft listener address (0.0.0.0)\n"
    "  KYTHIRA_DYNAMODB_RAFT_PORT            Raft listener port (7000)\n"
    "  KYTHIRA_DYNAMODB_PEER_GATEWAYS        id=host:port,... every other voter's\n"
    "                                        gateway, for forwarded requests\n"
    "  KYTHIRA_DYNAMODB_FORWARD_SECRET       shared secret between gateways\n"
    "                                        (16 or more characters)\n"
    "  KYTHIRA_DYNAMODB_FORWARD_CA           PEM bundle peers' certificates chain\n"
    "                                        to (system roots)\n"
    "  KYTHIRA_DYNAMODB_SPLIT_BYTES          a group splits at this many bytes;\n"
    "                                        0 never by size (100663296)\n"
    "  KYTHIRA_DYNAMODB_SPLIT_KEYS           or at this many keys; 0 never by\n"
    "                                        count (960000); both 0: no splits\n"
    "  KYTHIRA_DYNAMODB_SPLIT_INTERVAL_MS    least time between two splits of a\n"
    "                                        group (3600000)\n"
    "  KYTHIRA_DYNAMODB_LOG_LEVEL            Raft log level: trace, debug, info,\n"
    "                                        warning, error or critical (info)\n"
    "  KYTHIRA_DYNAMODB_COMPAT               switch=value,... the cluster's\n"
    "                                        compatibility profile, e.g.\n"
    "                                        throttling=off (AWS's behaviour)\n"
    "  KYTHIRA_DYNAMODB_KINESIS_ENDPOINT     host:port Kinesis streaming destinations\n"
    "                                        publish to (AWS's for the stream)\n"
    "  KYTHIRA_DYNAMODB_KINESIS_TLS          0 publishes over plain HTTP (1)\n"
    "  KYTHIRA_DYNAMODB_KINESIS_CA           PEM bundle the Kinesis endpoint chains\n"
    "                                        to (system roots); AWS_ACCESS_KEY_ID,\n"
    "                                        AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN\n"
    "                                        sign the calls\n"
    "  KYTHIRA_DYNAMODB_KMS                  kythira, aws, local or off: the key\n"
    "                                        provider tables are encrypted with\n"
    "                                        (kythira with the KMS module in the\n"
    "                                        node, else off)\n"
    "  KYTHIRA_DYNAMODB_KMS_PREVIOUS         the provider before, still opening\n"
    "                                        older tables' keys\n"
    "  KYTHIRA_DYNAMODB_ENCRYPT_AT_REST      owned or off: what a table naming no\n"
    "                                        key gets (owned)\n"
    "  KYTHIRA_DYNAMODB_KMS_OWNED_KEY        aws: the AWS key standing for the\n"
    "                                        owned key\n"
    "  KYTHIRA_DYNAMODB_KMS_REGION           the KMS's region (the gateway's)\n"
    "  KYTHIRA_DYNAMODB_KMS_ENDPOINT         host:port of AWS KMS, or of a Kythira\n"
    "                                        KMS on another cluster\n"
    "  KYTHIRA_DYNAMODB_KMS_CA               PEM bundle that endpoint chains to\n"
    "  KYTHIRA_DYNAMODB_KMS_PASSPHRASE       local: the master key's passphrase\n"
    "  KYTHIRA_DYNAMODB_BACKUP_DIR           directory backups live in (shared by\n"
    "                                        every node of a cluster)\n"
    "  KYTHIRA_DYNAMODB_BACKUP_S3_BUCKET     S3 bucket backups live in\n"
    "  KYTHIRA_DYNAMODB_BACKUP_S3_PREFIX     key prefix in that bucket\n"
    "  KYTHIRA_DYNAMODB_BACKUP_S3_REGION     its region (the AWS SDK default chain)\n"
    "  KYTHIRA_DYNAMODB_BACKUP_S3_ENDPOINT   an S3-compatible endpoint instead\n"
    "  KYTHIRA_DYNAMODB_BUCKET_DIR           export and import buckets, one directory\n"
    "                                        each (default <backup dir>/buckets)\n"
    "  KYTHIRA_DYNAMODB_REPLICA_PEERS        region=https://host:port,... global\n"
    "                                        tables' peer regions\n"
    "  KYTHIRA_DYNAMODB_REPLICA_ACCESS_KEY_ID      keys the peers know this\n"
    "  KYTHIRA_DYNAMODB_REPLICA_SECRET_ACCESS_KEY  cluster's replicator by\n"
    "  KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE  account:access_key_id:secret\n"
    "                                        per line: each account's replication\n"
    "                                        principal, with per-account tables\n"
    "  KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS the same, ','-separated\n"
    "  KYTHIRA_DYNAMODB_REPLICA_CA           PEM bundle peers' certificates chain to\n"
    "  KYTHIRA_DYNAMODB_STRONG_NODE_ID       this node's id in the strong host\n"
    "  KYTHIRA_DYNAMODB_STRONG_PEERS         id=region@http://host:port,... every\n"
    "                                        strong voter of the three regions;\n"
    "                                        unset: no multi-region strong tables\n"
    "  KYTHIRA_DYNAMODB_STRONG_RAFT_BIND     strong Raft listener address (0.0.0.0)\n"
    "  KYTHIRA_DYNAMODB_STRONG_RAFT_PORT     strong Raft listener port (7001)\n"
    "  KYTHIRA_DYNAMODB_STRONG_GATEWAYS      id=host:port,... every other strong\n"
    "                                        voter's gateway\n"
    "  KYTHIRA_DYNAMODB_STRONG_SECRET        secret strong voters forward with, the\n"
    "                                        same in all three regions (16+ chars)\n"
    "  KYTHIRA_DYNAMODB_STRONG_HEARTBEAT_MS  strong groups' heartbeat (250)\n"
    "  KYTHIRA_DYNAMODB_STRONG_ELECTION_MIN_MS, _MAX_MS  their election timeout\n"
    "                                        range (2500, 5000)\n"
    "  KYTHIRA_DYNAMODB_ROLES                layers this node runs: all four\n"
    "                                        (gateway,front_end,data,segments, the\n"
    "                                        default), or data (with segments, or\n"
    "                                        without it on SEGMENT_NODES) with any\n"
    "                                        of gateway and front_end, or those two\n"
    "                                        without data (front_end needs\n"
    "                                        DATA_NODES, gateway alone\n"
    "                                        FRONT_END_NODES), or segments alone\n"
    "                                        (a segment node: NODE_ID in\n"
    "                                        SEGMENT_NODES, DATA_DIR)\n"
    "  KYTHIRA_DYNAMODB_DATA_NODES           host:port,... data nodes' gateways a\n"
    "                                        front end without the data role asks\n"
    "                                        for routes first\n"
    "  KYTHIRA_DYNAMODB_FRONT_ENDS           front ends sharing each capacity\n"
    "                                        limit (the voters)\n"
    "  KYTHIRA_DYNAMODB_FRONT_END_NODES      host:port,... front ends a gateway\n"
    "                                        without the front_end role hands its\n"
    "                                        calls to\n"
    "  KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS     how long a drain lets requests finish\n"
    "                                        (10000)\n"
    "  KYTHIRA_DYNAMODB_SEGMENT_NODES        id=host:port[@group],... the segment\n"
    "                                        nodes holding the change log volumes\n"
    "                                        of data nodes without segments\n"
    "  KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS  how long a segment node may stay\n"
    "                                        silent before its volumes move\n"
    "                                        (60000, at least 1000)\n";

/// The header `GET /` and a data node's refusals carry the node's role set
/// in.
inline constexpr std::string_view k_roles_header = "x-kythira-roles";

/// Where a segment node serves the volumes of data nodes without the
/// `segments` role (.kiro/specs/dynamodb-independent-layers/ task 6): `POST`,
/// the body one `segment_volume_service` request, signed with the forward
/// secret over the path and body (`path_signed_text`).
inline constexpr std::string_view k_volume_path = "/_kythira/dynamodb/v1/volume";

/// Where a data node serves the live migration calls
/// (.kiro/specs/dynamodb-independent-layers/ task 7, migration.hpp), each
/// signed with the forward secret over its path and body.
inline constexpr std::string_view k_migration_admin_prefix = "/_kythira/dynamodb/v1/admin/";

namespace gateway_detail {

/// `id=value,...`. Error text on a malformed or repeated entry.
[[nodiscard]] inline auto parse_id_map(std::string_view name, std::string_view text)
    -> std::variant<std::map<std::string, std::string>, std::string> {
    std::map<std::string, std::string> out;
    for (const auto raw : split(text, ',')) {
        const auto entry = trim(raw);
        if (entry.empty()) {
            continue;
        }
        const auto eq = entry.find('=');
        if (eq == std::string_view::npos || eq == 0 || eq + 1 == entry.size()) {
            return std::string(name) + ": expected id=value, got '" + std::string(entry) + "'";
        }
        if (!out.emplace(std::string(trim(entry.substr(0, eq))),
                         std::string(trim(entry.substr(eq + 1))))
                 .second) {
            return std::string(name) + ": id '" + std::string(entry.substr(0, eq)) +
                   "' appears twice";
        }
    }
    return out;
}

/// `host:port`, or `[v6]:port`.
[[nodiscard]] inline auto parse_host_port(std::string_view text) -> std::optional<forward_peer> {
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    auto host = text.substr(0, colon);
    if (host.size() > 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    const auto port = number<std::uint16_t>(text.substr(colon + 1));
    if (!port || *port == 0 || host.empty()) {
        return std::nullopt;
    }
    return forward_peer{std::string(host), *port};
}

/// Reads the cluster settings into `c.cluster`; error text on failure.
[[nodiscard]] inline auto cluster_from_env(const env_lookup& env, gateway_config& c)
    -> std::optional<std::string> {
    auto& k = c.cluster;
    if (auto v = env("KYTHIRA_DYNAMODB_FRONT_ENDS")) {
        const auto n = number<std::size_t>(trim(*v));
        if (!n || *n == 0) {
            return "KYTHIRA_DYNAMODB_FRONT_ENDS: not a positive count: '" + *v + "'";
        }
        k.front_ends = *n;
    }
    if (auto v = env("KYTHIRA_DYNAMODB_DATA_NODES"); v && !trim(*v).empty()) {
        std::string_view rest = *v;
        while (!rest.empty()) {
            const auto comma = rest.find(',');
            const auto entry = trim(rest.substr(0, comma));
            rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
            if (entry.empty()) {
                continue;
            }
            const auto hp = parse_host_port(entry);
            if (!hp) {
                return "KYTHIRA_DYNAMODB_DATA_NODES: '" + std::string(entry) + "' is not host:port";
            }
            k.data_nodes.push_back(*hp);
        }
        k.forward_secret = env("KYTHIRA_DYNAMODB_FORWARD_SECRET").value_or("");
        if (k.forward_secret.size() < k_min_forward_secret) {
            return "KYTHIRA_DYNAMODB_FORWARD_SECRET is required with KYTHIRA_DYNAMODB_DATA_NODES, "
                   "and needs " +
                   std::to_string(k_min_forward_secret) + " or more characters";
        }
    }
    if (auto v = env("KYTHIRA_DYNAMODB_FRONT_END_NODES"); v && !trim(*v).empty()) {
        std::string_view rest = *v;
        while (!rest.empty()) {
            const auto comma = rest.find(',');
            const auto entry = trim(rest.substr(0, comma));
            rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
            if (entry.empty()) {
                continue;
            }
            const auto hp = parse_host_port(entry);
            if (!hp) {
                return "KYTHIRA_DYNAMODB_FRONT_END_NODES: '" + std::string(entry) +
                       "' is not host:port";
            }
            k.front_end_nodes.push_back(*hp);
        }
        k.forward_secret = env("KYTHIRA_DYNAMODB_FORWARD_SECRET").value_or("");
        if (k.forward_secret.size() < k_min_forward_secret) {
            return "KYTHIRA_DYNAMODB_FORWARD_SECRET is required with "
                   "KYTHIRA_DYNAMODB_FRONT_END_NODES, and needs " +
                   std::to_string(k_min_forward_secret) + " or more characters";
        }
    }
    if (auto v = env("KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS")) {
        const auto n = number<std::uint64_t>(trim(*v));
        if (!n) {
            return "KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS: not a count: '" + *v + "'";
        }
        k.drain_timeout = std::chrono::milliseconds{static_cast<std::int64_t>(*n)};
    }
    if (auto v = env("KYTHIRA_DYNAMODB_SEGMENT_NODES"); v && !trim(*v).empty()) {
        // Entries may be spaced, as in the other lists.
        std::string list;
        for (const char ch : *v) {
            if (ch != ' ' && ch != '\t') {
                list += ch;
            }
        }
        try {
            k.segment_nodes = kythira::parse_segment_nodes(list);
        } catch (const std::invalid_argument& e) {
            return std::string("KYTHIRA_DYNAMODB_SEGMENT_NODES: ") + e.what();
        }
        k.forward_secret = env("KYTHIRA_DYNAMODB_FORWARD_SECRET").value_or("");
        if (k.forward_secret.size() < k_min_forward_secret) {
            return "KYTHIRA_DYNAMODB_FORWARD_SECRET is required with "
                   "KYTHIRA_DYNAMODB_SEGMENT_NODES, and needs " +
                   std::to_string(k_min_forward_secret) + " or more characters";
        }
    }
    if (auto v = env("KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS")) {
        const auto n = number<std::uint64_t>(trim(*v));
        if (!n || *n < 1000) {
            return "KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS: not a count of 1000 or more: '" + *v +
                   "'";
        }
        k.volume_replace_after = std::chrono::milliseconds{static_cast<std::int64_t>(*n)};
    }
    if (auto v = env("KYTHIRA_DYNAMODB_DISCARD_REPLICAS")) {
        if (*v != "0" && *v != "1") {
            return "KYTHIRA_DYNAMODB_DISCARD_REPLICAS: expected 0 or 1, got '" + *v + "'";
        }
        k.discard_replicas = *v == "1";
    }
    const auto peers = env("KYTHIRA_DYNAMODB_PEERS");
    if (!peers || trim(*peers).empty()) {
        if (c.engine != "memory") {
            return std::string("KYTHIRA_DYNAMODB_ENGINE=") + c.engine +
                   " needs a cluster: set KYTHIRA_DYNAMODB_PEERS (it may list only this node)";
        }
        return std::nullopt;
    }
    auto parsed = parse_id_map("KYTHIRA_DYNAMODB_PEERS", *peers);
    if (auto* e = std::get_if<std::string>(&parsed)) {
        return *e;
    }
    k.peers = std::move(std::get<0>(parsed));
    k.node_id = env("KYTHIRA_DYNAMODB_NODE_ID").value_or("");
    if (k.node_id.empty()) {
        return std::string("KYTHIRA_DYNAMODB_NODE_ID is required with KYTHIRA_DYNAMODB_PEERS");
    }
    if (!k.peers.contains(k.node_id)) {
        return "KYTHIRA_DYNAMODB_PEERS must include this node's own id '" + k.node_id + "'";
    }
    if (auto v = env("KYTHIRA_DYNAMODB_VOTERS"); v && !trim(*v).empty()) {
        std::string_view rest = *v;
        while (!rest.empty()) {
            const auto comma = rest.find(',');
            const auto entry = std::string(trim(rest.substr(0, comma)));
            rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
            if (entry.empty()) {
                continue;
            }
            if (!k.peers.contains(entry)) {
                return "KYTHIRA_DYNAMODB_VOTERS: '" + entry + "' is not in KYTHIRA_DYNAMODB_PEERS";
            }
            if (std::find(k.voters.begin(), k.voters.end(), entry) == k.voters.end()) {
                k.voters.push_back(entry);
            }
        }
        // Sorted as the peers are, so a voter's position (its split id
        // range) is the same whatever order the list is written in.
        std::sort(k.voters.begin(), k.voters.end());
    }
    k.raft_bind = env("KYTHIRA_DYNAMODB_RAFT_BIND").value_or("0.0.0.0");
    if (auto v = env("KYTHIRA_DYNAMODB_RAFT_PORT")) {
        const auto p = number<std::uint16_t>(*v);
        if (!p) {
            return "KYTHIRA_DYNAMODB_RAFT_PORT: not a port: '" + *v + "'";
        }
        k.raft_port = *p;
    }
    k.forward_ca_path = env("KYTHIRA_DYNAMODB_FORWARD_CA").value_or("");
    for (const auto& [name, field] : {std::pair{"KYTHIRA_DYNAMODB_SPLIT_BYTES", &k.split_bytes},
                                      std::pair{"KYTHIRA_DYNAMODB_SPLIT_KEYS", &k.split_keys}}) {
        if (auto v = env(name)) {
            const auto n = number<std::uint64_t>(*v);
            if (!n) {
                return std::string(name) + ": not a count: '" + *v + "'";
            }
            *field = *n;
        }
    }
    if (auto v = env("KYTHIRA_DYNAMODB_SPLIT_INTERVAL_MS")) {
        const auto n = number<std::uint64_t>(*v);
        if (!n || *n == 0) {
            return "KYTHIRA_DYNAMODB_SPLIT_INTERVAL_MS: not a positive count: '" + *v + "'";
        }
        k.split_interval = std::chrono::milliseconds{static_cast<std::int64_t>(*n)};
    }
    if (k.peers.size() > 1) {
        k.forward_secret = env("KYTHIRA_DYNAMODB_FORWARD_SECRET").value_or("");
        if (k.forward_secret.size() < k_min_forward_secret) {
            return "KYTHIRA_DYNAMODB_FORWARD_SECRET is required with more than one peer, and "
                   "needs " +
                   std::to_string(k_min_forward_secret) + " or more characters";
        }
        auto gw = parse_id_map("KYTHIRA_DYNAMODB_PEER_GATEWAYS",
                               env("KYTHIRA_DYNAMODB_PEER_GATEWAYS").value_or(""));
        if (auto* e = std::get_if<std::string>(&gw)) {
            return *e;
        }
        for (const auto& [id, text] : std::get<0>(gw)) {
            const auto hp = parse_host_port(text);
            if (!hp) {
                return "KYTHIRA_DYNAMODB_PEER_GATEWAYS: '" + text + "' is not host:port";
            }
            k.peer_gateways.emplace(id, *hp);
        }
        for (const auto& [id, url] : k.peers) {
            if (id != k.node_id && !k.peer_gateways.contains(id)) {
                return "KYTHIRA_DYNAMODB_PEER_GATEWAYS has no gateway for peer '" + id + "'";
            }
        }
    }
    if (c.engine == "rocksdb" && c.data_dir.empty()) {
        return std::string("KYTHIRA_DYNAMODB_ENGINE=rocksdb needs KYTHIRA_DYNAMODB_DATA_DIR");
    }
    return std::nullopt;
}

/// `KYTHIRA_DYNAMODB_ROLES` into `c.roles`; the error text for a set this
/// build cannot serve, naming what it lacks. Read after the cluster
/// settings, since a node without the client roles must be a voter.
/// A segment node (`KYTHIRA_DYNAMODB_ROLES=segments`, task 6): the
/// refusal's text, or none. It runs alone, holds no replica, finds itself
/// in `SEGMENT_NODES` under `NODE_ID`, and keeps its volumes on disk.
[[nodiscard]] inline auto segment_node_problem(const env_lookup& env, gateway_config& c,
                                               const std::string& named)
    -> std::optional<std::string> {
    using kythira::layers::role;
    if (c.roles.has(role::gateway) || c.roles.has(role::front_end)) {
        return named +
               "the segments role without data is a segment node, which runs nothing else: "
               "KYTHIRA_DYNAMODB_ROLES=segments, or add data";
    }
    if (c.cluster.enabled()) {
        return named +
               "a segment node holds no replica, so it is no voter: unset "
               "KYTHIRA_DYNAMODB_PEERS";
    }
    c.cluster.node_id = env("KYTHIRA_DYNAMODB_NODE_ID").value_or("");
    if (c.cluster.node_id.empty() ||
        !kythira::segment_node_of(c.cluster.segment_nodes, c.cluster.node_id)) {
        return named +
               "a segment node finds itself in KYTHIRA_DYNAMODB_SEGMENT_NODES: set "
               "KYTHIRA_DYNAMODB_NODE_ID to its id there";
    }
    if (c.data_dir.empty()) {
        return named + "a segment node keeps its volumes in KYTHIRA_DYNAMODB_DATA_DIR: set it";
    }
    return std::nullopt;
}

/// A data node without the `segments` role (task 6): the refusal's text,
/// or none. Its change log goes to a volume on a segment node, so there
/// must be enough of them for every founding voter's volume to have its
/// own.
[[nodiscard]] inline auto volume_placement_problem(const gateway_config& c,
                                                   const std::string& named)
    -> std::optional<std::string> {
    if (c.cluster.segment_nodes.empty()) {
        return named +
               "a data node without the segments role keeps its change log in a volume on a "
               "segment node: set KYTHIRA_DYNAMODB_SEGMENT_NODES (and "
               "KYTHIRA_DYNAMODB_FORWARD_SECRET), or add segments";
    }
    try {
        (void)kythira::initial_volume_assignments(k_volume_service, c.cluster.founding_voters(),
                                                  c.cluster.segment_nodes);
    } catch (const std::invalid_argument& e) {
        return named + e.what();
    }
    return std::nullopt;
}

[[nodiscard]] inline auto roles_from_env(const env_lookup& env, gateway_config& c)
    -> std::optional<std::string> {
    using kythira::layers::role;
    const auto text = env("KYTHIRA_DYNAMODB_ROLES");
    if (!text) {
        return std::nullopt;
    }
    std::string names;
    for (const char ch : *text) {
        if (ch != ' ' && ch != '\t') {
            names += ch;
        }
    }
    if (names.empty()) {
        return std::string(
            "KYTHIRA_DYNAMODB_ROLES is set but names no role (gateway, front_end, data, "
            "segments; unset runs all four)");
    }
    try {
        c.roles = kythira::layers::role_set::parse(names);
    } catch (const std::invalid_argument& e) {
        return std::string("KYTHIRA_DYNAMODB_ROLES: ") + e.what();
    }
    if (c.roles == kythira::layers::role_set::all()) {
        return std::nullopt;
    }
    const auto named = "KYTHIRA_DYNAMODB_ROLES=" + c.roles.to_string() + ": ";
    if (!c.roles.has(role::data)) {
        if (c.roles.has(role::segments)) {
            return segment_node_problem(env, c, named);
        }
        // A front end with no replica (task 4).
        if (c.cluster.enabled()) {
            return named +
                   "a node without the data role holds no replica, so it is no voter: unset "
                   "KYTHIRA_DYNAMODB_PEERS and list the data nodes' gateways in "
                   "KYTHIRA_DYNAMODB_DATA_NODES";
        }
        if (!c.roles.has(role::front_end)) {
            // A gateway alone (task 5): it keeps nothing and reaches the
            // data only through the front ends it hands calls to.
            if (c.cluster.front_end_nodes.empty()) {
                return named +
                       "a gateway without its front end hands each call to one on another "
                       "node: set KYTHIRA_DYNAMODB_FRONT_END_NODES (and "
                       "KYTHIRA_DYNAMODB_FORWARD_SECRET)";
            }
            if (!c.cluster.data_nodes.empty()) {
                return named +
                       "a gateway alone reaches no data node: unset KYTHIRA_DYNAMODB_DATA_NODES";
            }
            return std::nullopt;
        }
        if (c.cluster.data_nodes.empty()) {
            return named +
                   "a node without the data role reaches the data nodes through their gateways: "
                   "set KYTHIRA_DYNAMODB_DATA_NODES (and KYTHIRA_DYNAMODB_FORWARD_SECRET)";
        }
        if (c.cluster.front_ends == 0) {
            return named +
                   "a front end without the data role must know its share of each capacity "
                   "limit: set KYTHIRA_DYNAMODB_FRONT_ENDS to the number of front ends";
        }
        return std::nullopt;
    }
    if (!c.roles.has(role::segments)) {
        if (auto e = volume_placement_problem(c, named)) {
            return e;
        }
    }
    if (c.roles.has(role::gateway) && !c.roles.has(role::front_end) &&
        c.cluster.front_end_nodes.empty()) {
        return named +
               "a gateway without its front end hands each call to one on another node: set "
               "KYTHIRA_DYNAMODB_FRONT_END_NODES";
    }
    if (!c.cluster.enabled()) {
        return named +
               "a node without the gateway and front_end roles serves no client, so it must be "
               "a data node of a cluster: set KYTHIRA_DYNAMODB_PEERS";
    }
    return std::nullopt;
}

/// `KYTHIRA_DYNAMODB_STRONG_*` into `c.strong` (task 27); the error text
/// on a bad setting. The strong host needs a cluster, exactly three
/// regions with the same number of voters each, this node among its own
/// region's, and a gateway for every other strong voter.
[[nodiscard]] inline auto strong_from_env(const env_lookup& env, gateway_config& c)
    -> std::optional<std::string> {
    const auto text = env("KYTHIRA_DYNAMODB_STRONG_PEERS").value_or("");
    if (trim(text).empty()) {
        return std::nullopt;
    }
    auto& k = c.strong;
    if (!c.cluster.enabled()) {
        return std::string(
            "KYTHIRA_DYNAMODB_STRONG_PEERS needs a cluster: set "
            "KYTHIRA_DYNAMODB_PEERS");
    }
    auto parsed = parse_id_map("KYTHIRA_DYNAMODB_STRONG_PEERS", text);
    if (auto* e = std::get_if<std::string>(&parsed)) {
        return *e;
    }
    for (const auto& [id, value] : std::get<0>(parsed)) {
        const auto at = value.find('@');
        if (at == std::string::npos || at == 0 || at + 1 == value.size()) {
            return "KYTHIRA_DYNAMODB_STRONG_PEERS: expected id=region@url, got '" + id + "=" +
                   value + "'";
        }
        k.peers.emplace(id, strong_peer{value.substr(0, at), value.substr(at + 1)});
    }
    k.node_id = env("KYTHIRA_DYNAMODB_STRONG_NODE_ID").value_or("");
    if (k.node_id.empty()) {
        return std::string(
            "KYTHIRA_DYNAMODB_STRONG_NODE_ID is required with KYTHIRA_DYNAMODB_STRONG_PEERS");
    }
    const auto self = k.peers.find(k.node_id);
    if (self == k.peers.end()) {
        return "KYTHIRA_DYNAMODB_STRONG_PEERS must include this node's own id '" + k.node_id + "'";
    }
    if (self->second.region != c.front.region) {
        return "KYTHIRA_DYNAMODB_STRONG_PEERS puts this node in region '" + self->second.region +
               "', but KYTHIRA_DYNAMODB_REGION is '" + c.front.region + "'";
    }
    const auto regions = k.regions();
    if (regions.size() != strong_config::k_regions) {
        return "KYTHIRA_DYNAMODB_STRONG_PEERS must name exactly three regions, not " +
               std::to_string(regions.size());
    }
    const auto per_region = k.voters_in(regions.front()).size();
    for (const auto& r : regions) {
        if (k.voters_in(r).size() != per_region) {
            return std::string(
                "KYTHIRA_DYNAMODB_STRONG_PEERS must give every region the same "
                "number of voters, so that no region holds a quorum alone");
        }
    }
    k.raft_bind = env("KYTHIRA_DYNAMODB_STRONG_RAFT_BIND").value_or("0.0.0.0");
    if (auto v = env("KYTHIRA_DYNAMODB_STRONG_RAFT_PORT")) {
        const auto p = number<std::uint16_t>(*v);
        if (!p) {
            return "KYTHIRA_DYNAMODB_STRONG_RAFT_PORT: not a port: '" + *v + "'";
        }
        k.raft_port = *p;
    }
    for (const auto& [name, field] :
         {std::pair{"KYTHIRA_DYNAMODB_STRONG_HEARTBEAT_MS", &k.heartbeat},
          std::pair{"KYTHIRA_DYNAMODB_STRONG_ELECTION_MIN_MS", &k.election_min},
          std::pair{"KYTHIRA_DYNAMODB_STRONG_ELECTION_MAX_MS", &k.election_max}}) {
        if (auto v = env(name)) {
            const auto n = number<std::uint32_t>(*v);
            if (!n || *n == 0) {
                return std::string(name) + ": not a positive count: '" + *v + "'";
            }
            *field = std::chrono::milliseconds{*n};
        }
    }
    if (k.election_max <= k.election_min || k.election_min <= k.heartbeat) {
        return std::string(
            "KYTHIRA_DYNAMODB_STRONG_*_MS: need heartbeat < election min < election max");
    }
    k.forward_secret = env("KYTHIRA_DYNAMODB_STRONG_SECRET").value_or("");
    if (k.forward_secret.size() < k_min_forward_secret) {
        return "KYTHIRA_DYNAMODB_STRONG_SECRET is required with KYTHIRA_DYNAMODB_STRONG_PEERS, "
               "and needs " +
               std::to_string(k_min_forward_secret) + " or more characters";
    }
    auto gw = parse_id_map("KYTHIRA_DYNAMODB_STRONG_GATEWAYS",
                           env("KYTHIRA_DYNAMODB_STRONG_GATEWAYS").value_or(""));
    if (auto* e = std::get_if<std::string>(&gw)) {
        return *e;
    }
    for (const auto& [id, hp_text] : std::get<0>(gw)) {
        const auto hp = parse_host_port(hp_text);
        if (!hp) {
            return "KYTHIRA_DYNAMODB_STRONG_GATEWAYS: '" + hp_text + "' is not host:port";
        }
        k.gateways.emplace(id, *hp);
    }
    for (const auto& [id, p] : k.peers) {
        if (id != k.node_id && !k.gateways.contains(id)) {
            return "KYTHIRA_DYNAMODB_STRONG_GATEWAYS has no gateway for strong peer '" + id + "'";
        }
    }
    return std::nullopt;
}

/// `KYTHIRA_DYNAMODB_REPLICA_*` into `c.replica_peers`; the error text on
/// a bad setting.
[[nodiscard]] inline auto replica_peers_from_env(const env_lookup& env, gateway_config& c)
    -> std::optional<std::string> {
    const auto text = env("KYTHIRA_DYNAMODB_REPLICA_PEERS").value_or("");
    if (trim(text).empty()) {
        return std::nullopt;
    }
    auto peers = parse_id_map("KYTHIRA_DYNAMODB_REPLICA_PEERS", text);
    if (auto* e = std::get_if<std::string>(&peers)) {
        return *e;
    }
    const auto key = env("KYTHIRA_DYNAMODB_REPLICA_ACCESS_KEY_ID").value_or("");
    const auto secret = env("KYTHIRA_DYNAMODB_REPLICA_SECRET_ACCESS_KEY").value_or("");
    if (key.empty() || secret.empty()) {
        return std::string(
            "KYTHIRA_DYNAMODB_REPLICA_PEERS needs KYTHIRA_DYNAMODB_REPLICA_ACCESS_KEY_ID and "
            "KYTHIRA_DYNAMODB_REPLICA_SECRET_ACCESS_KEY");
    }
    // Each account's replication principal (task 28), from a file or, for
    // tests, inline.
    std::map<std::string, std::pair<std::string, std::string>, std::less<>> account_keys;
    const auto read_account_keys = [&](std::string_view what, std::string_view text,
                                       char sep) -> std::optional<std::string> {
        std::size_t pos = 0;
        while (pos <= text.size()) {
            const auto end = std::min(text.find(sep, pos), text.size());
            const auto line = trim(text.substr(pos, end - pos));
            pos = end + 1;
            if (line.empty() || line.starts_with('#')) {
                continue;
            }
            const auto a = line.find(':');
            const auto b = a == std::string_view::npos ? a : line.find(':', a + 1);
            if (b == std::string_view::npos || a == 0 || b == a + 1 || b + 1 == line.size()) {
                return std::string(what) + ": expected account:access_key_id:secret, got '" +
                       std::string(line.substr(0, a)) + ":...'";
            }
            account_keys[std::string(line.substr(0, a))] = {
                std::string(line.substr(a + 1, b - a - 1)), std::string(line.substr(b + 1))};
        }
        return std::nullopt;
    };
    if (auto path = env("KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE")) {
        std::ifstream in(*path);
        if (!in) {
            return "KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE: cannot read '" + *path + "'";
        }
        std::ostringstream text;
        text << in.rdbuf();
        if (auto e =
                read_account_keys("KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE", text.str(), '\n')) {
            return e;
        }
    }
    if (auto text = env("KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS")) {
        if (auto e = read_account_keys("KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS", *text, ',')) {
            return e;
        }
    }
    for (const auto& [region, url] : std::get<0>(peers)) {
        if (region == c.front.region) {
            return "KYTHIRA_DYNAMODB_REPLICA_PEERS names this cluster's own region '" + region +
                   "'";
        }
        replication_peer_config p;
        p.region = region;
        std::string_view rest = url;
        if (rest.starts_with("https://")) {
            rest.remove_prefix(8);
        } else if (rest.starts_with("http://")) {
            rest.remove_prefix(7);
            p.tls = false;
        } else {
            return "KYTHIRA_DYNAMODB_REPLICA_PEERS: '" + url +
                   "' is not http://host:port or https://host:port";
        }
        if (!parse_host_port(std::string(rest))) {
            return "KYTHIRA_DYNAMODB_REPLICA_PEERS: '" + url +
                   "' is not http://host:port or https://host:port";
        }
        p.endpoint = std::string(rest);
        p.ca_path = env("KYTHIRA_DYNAMODB_REPLICA_CA").value_or("");
        p.access_key_id = key;
        p.secret_access_key = secret;
        p.account_keys = account_keys;
        c.replica_peers.push_back(std::move(p));
    }
    return std::nullopt;
}

}  // namespace gateway_detail

/// Builds the configuration from the environment. Returns the error text
/// on a bad or missing setting.
[[nodiscard]] inline auto gateway_config_from_env(const env_lookup& env)
    -> std::variant<gateway_config, std::string> {
    using gateway_detail::number;
    gateway_config c;
    c.http.port = 8000;
    if (auto v = env("KYTHIRA_DYNAMODB_BIND")) {
        c.http.bind_address = *v;
    }
    if (auto v = env("KYTHIRA_DYNAMODB_PORT")) {
        const auto p = number<std::uint16_t>(*v);
        if (!p) {
            return "KYTHIRA_DYNAMODB_PORT: not a port: '" + *v + "'";
        }
        c.http.port = *p;
    }
    c.http.tls_cert_path = env("KYTHIRA_DYNAMODB_TLS_CERT").value_or("");
    c.http.tls_key_path = env("KYTHIRA_DYNAMODB_TLS_KEY").value_or("");
    if (auto v = env("KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT")) {
        if (*v != "0" && *v != "1") {
            return "KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT: expected 0 or 1, got '" + *v + "'";
        }
        c.http.insecure_plaintext = *v == "1";
    }
    if (!c.http.insecure_plaintext &&
        (c.http.tls_cert_path.empty() || c.http.tls_key_path.empty())) {
        return std::string(
            "KYTHIRA_DYNAMODB_TLS_CERT and KYTHIRA_DYNAMODB_TLS_KEY are required "
            "(or KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT=1 for tests)");
    }
    // DynamoDB items are up to 400 KB and a request carries one; leave
    // room for the JSON around it and for BatchWriteItem's 25 items later.
    c.http.max_body_bytes = std::uint64_t{16} * 1024 * 1024;
    c.front.region = env("KYTHIRA_DYNAMODB_REGION").value_or("us-east-1");
    c.front.partition = env("KYTHIRA_DYNAMODB_PARTITION").value_or("aws");
    c.front.advertised_endpoint = env("KYTHIRA_DYNAMODB_ADVERTISED_ENDPOINT").value_or("");

    std::string keys_error;
    if (auto path = env("KYTHIRA_DYNAMODB_STATIC_KEYS_FILE")) {
        std::ifstream in(*path);
        if (!in) {
            return "KYTHIRA_DYNAMODB_STATIC_KEYS_FILE: cannot read '" + *path + "'";
        }
        std::ostringstream text;
        text << in.rdbuf();
        auto keys = parse_static_keys(text.str(), '\n');
        if (auto* e = std::get_if<std::string>(&keys)) {
            return "KYTHIRA_DYNAMODB_STATIC_KEYS_FILE: " + *e;
        }
        c.keys = std::move(std::get<0>(keys));
    }
    if (auto text = env("KYTHIRA_DYNAMODB_STATIC_KEYS")) {
        auto keys = parse_static_keys(*text, ',');
        if (auto* e = std::get_if<std::string>(&keys)) {
            return "KYTHIRA_DYNAMODB_STATIC_KEYS: " + *e;
        }
        for (auto& k : std::get<0>(keys)) {
            c.keys.push_back(std::move(k));
        }
    }
    if (auto v = env("KYTHIRA_DYNAMODB_AUTH")) {
        if (*v == "static") {
            c.auth = auth_mode::static_keys;
        } else if (*v == "iam") {
            c.auth = auth_mode::iam;
        } else if (*v == "both") {
            c.auth = auth_mode::both;
        } else {
            return "KYTHIRA_DYNAMODB_AUTH: static, iam or both, not '" + *v + "'";
        }
    }
    if (c.keys.empty() && c.auth != auth_mode::iam) {
        return std::string(
            "no access keys: set KYTHIRA_DYNAMODB_STATIC_KEYS_FILE or "
            "KYTHIRA_DYNAMODB_STATIC_KEYS");
    }
    if (!c.keys.empty() && c.auth == auth_mode::iam) {
        return std::string(
            "KYTHIRA_DYNAMODB_AUTH=iam takes no static keys: use both, or unset "
            "KYTHIRA_DYNAMODB_STATIC_KEYS_FILE and KYTHIRA_DYNAMODB_STATIC_KEYS");
    }
    // The tables belong to one account. A key of any other account is
    // refused every call (static keys get no cross-account access), so
    // keys of several accounts need the owner named.
    if (auto v = env("KYTHIRA_DYNAMODB_ACCOUNT_ID")) {
        if (v->size() != 12 || !std::all_of(v->begin(), v->end(), [](unsigned char ch) {
                return std::isdigit(ch) != 0;
            })) {
            return "KYTHIRA_DYNAMODB_ACCOUNT_ID: not a 12-digit account id: '" + *v + "'";
        }
        c.front.account = *v;
    } else if (c.keys.empty()) {
        return std::string(
            "KYTHIRA_DYNAMODB_ACCOUNT_ID is required with KYTHIRA_DYNAMODB_AUTH=iam: the account "
            "that owns the tables");
    } else {
        c.front.account = c.keys.front().account;
        for (const auto& k : c.keys) {
            if (k.account != c.front.account) {
                return std::string(
                    "the access keys name more than one account: set "
                    "KYTHIRA_DYNAMODB_ACCOUNT_ID to the account that owns the tables");
            }
        }
    }

    // Provisioned capacity per account (task 28): "read:write" units.
    const auto units_pair =
        [](std::string_view text) -> std::optional<std::pair<std::uint64_t, std::uint64_t>> {
        const auto colon = text.find(':');
        if (colon == std::string_view::npos) {
            return std::nullopt;
        }
        const auto r = number<std::uint64_t>(std::string(text.substr(0, colon)));
        const auto w = number<std::uint64_t>(std::string(text.substr(colon + 1)));
        if (!r || !w || *r == 0 || *w == 0) {
            return std::nullopt;
        }
        return std::pair{*r, *w};
    };
    // "account=a:b,..." into `out`; `what` names the pair in the error.
    const auto per_account =
        [&](const char* name, std::string_view what,
            std::map<std::string, std::pair<std::uint64_t, std::uint64_t>>& out)
        -> std::optional<std::string> {
        const auto v = env(name);
        if (!v) {
            return std::nullopt;
        }
        std::string_view rest(*v);
        while (!rest.empty()) {
            const auto comma = rest.find(',');
            const auto entry = gateway_detail::trim(rest.substr(0, comma));
            rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
            if (entry.empty()) {
                continue;
            }
            const auto eq = entry.find('=');
            const auto account =
                eq == std::string_view::npos ? std::string_view{} : entry.substr(0, eq);
            const auto u =
                eq == std::string_view::npos ? std::nullopt : units_pair(entry.substr(eq + 1));
            if (account.size() != 12 ||
                !std::all_of(account.begin(), account.end(),
                             [](unsigned char ch) { return std::isdigit(ch) != 0; }) ||
                !u) {
                return std::string(name) + ": expected account=" + std::string(what) + ", got '" +
                       std::string(entry) + "'";
            }
            out[std::string(account)] = *u;
        }
        return std::nullopt;
    };
    if (auto v = env("KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT")) {
        const auto u = units_pair(*v);
        if (!u) {
            return "KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT: expected read:write units, got '" + *v +
                   "'";
        }
        c.front.default_account_limit = *u;
    }
    if (auto e =
            per_account("KYTHIRA_DYNAMODB_ACCOUNT_LIMITS", "read:write", c.front.account_limits)) {
        return *e;
    }
    if (auto v = env("KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT")) {
        const auto u = units_pair(*v);
        if (!u) {
            return "KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT: expected tables:operations, got '" + *v +
                   "'";
        }
        c.front.default_table_limit = *u;
    }
    if (auto e = per_account("KYTHIRA_DYNAMODB_TABLE_LIMITS", "tables:operations",
                             c.front.table_limits)) {
        return *e;
    }

    if (auto v = env("KYTHIRA_DYNAMODB_NAMESPACES")) {
        if (*v != "on" && *v != "off") {
            return "KYTHIRA_DYNAMODB_NAMESPACES: on or off, not '" + *v + "'";
        }
        c.namespaces = *v == "on";
    }

    c.data_dir = env("KYTHIRA_DYNAMODB_DATA_DIR").value_or("");
    if (auto v = env("KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES")) {
        const auto f = number<std::uint64_t>(*v);
        if (!f) {
            return "KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES: not a byte count: '" + *v + "'";
        }
        c.disk_floor_bytes = *f;
    }
    if (auto v = env("KYTHIRA_DYNAMODB_MAX_CONNECTIONS")) {
        const auto n = number<std::size_t>(*v);
        if (!n || *n == 0) {
            return "KYTHIRA_DYNAMODB_MAX_CONNECTIONS: not a positive count: '" + *v + "'";
        }
        c.http.max_connections = *n;
    }
    c.engine = env("KYTHIRA_DYNAMODB_ENGINE").value_or("memory");
    if (c.engine != "memory" && c.engine != "rocksdb") {
        return "KYTHIRA_DYNAMODB_ENGINE: unknown engine '" + c.engine + "' (memory or rocksdb)";
    }
    if (auto v = env("KYTHIRA_DYNAMODB_LOG_LEVEL")) {
        static constexpr std::array<std::pair<std::string_view, kythira::log_level>, 6> k_levels{{
            {"trace", kythira::log_level::trace},
            {"debug", kythira::log_level::debug},
            {"info", kythira::log_level::info},
            {"warning", kythira::log_level::warning},
            {"error", kythira::log_level::error},
            {"critical", kythira::log_level::critical},
        }};
        const auto* it = std::ranges::find(k_levels, gateway_detail::trim(*v),
                                           &std::pair<std::string_view, kythira::log_level>::first);
        if (it == k_levels.end()) {
            return "KYTHIRA_DYNAMODB_LOG_LEVEL: unknown level '" + *v +
                   "' (trace, debug, info, warning, error or critical)";
        }
        c.log_level = it->second;
    }
    if (auto v = env("KYTHIRA_DYNAMODB_COMPAT")) {
        std::vector<std::pair<std::string, std::string>> settings;
        for (const auto part : gateway_detail::split(*v, ',')) {
            const auto entry = gateway_detail::trim(part);
            if (entry.empty()) {
                continue;
            }
            const auto eq = entry.find('=');
            if (eq == std::string_view::npos) {
                return "KYTHIRA_DYNAMODB_COMPAT: '" + std::string(entry) + "' is not switch=value";
            }
            settings.emplace_back(std::string(gateway_detail::trim(entry.substr(0, eq))),
                                  std::string(gateway_detail::trim(entry.substr(eq + 1))));
        }
        auto profile = cluster_profile(settings);
        if (!profile) {
            return "KYTHIRA_DYNAMODB_COMPAT: " + profile.error().message.value_or("invalid");
        }
        c.compat = *profile;
    }
    if (auto e = gateway_detail::cluster_from_env(env, c)) {
        return *e;
    }
    if (auto e = gateway_detail::roles_from_env(env, c)) {
        return *e;
    }
    if (!c.cluster.data_nodes.empty() && c.roles.has(kythira::layers::role::data)) {
        return std::string(
            "KYTHIRA_DYNAMODB_DATA_NODES is for a front end without the data role "
            "(KYTHIRA_DYNAMODB_ROLES=gateway,front_end); a data node finds the others through "
            "KYTHIRA_DYNAMODB_PEERS");
    }
    if (!c.cluster.front_end_nodes.empty() && (c.roles.has(kythira::layers::role::front_end) ||
                                               !c.roles.has(kythira::layers::role::gateway))) {
        return std::string(
            "KYTHIRA_DYNAMODB_FRONT_END_NODES is only for a gateway without the front_end role "
            "(KYTHIRA_DYNAMODB_ROLES=gateway, or gateway,data,segments)");
    }
    c.backup_dir = env("KYTHIRA_DYNAMODB_BACKUP_DIR").value_or("");
    c.backup_s3_bucket = env("KYTHIRA_DYNAMODB_BACKUP_S3_BUCKET").value_or("");
    c.backup_s3_prefix = env("KYTHIRA_DYNAMODB_BACKUP_S3_PREFIX").value_or("");
    c.backup_s3_region = env("KYTHIRA_DYNAMODB_BACKUP_S3_REGION").value_or("");
    c.backup_s3_endpoint = env("KYTHIRA_DYNAMODB_BACKUP_S3_ENDPOINT").value_or("");
    c.bucket_dir = env("KYTHIRA_DYNAMODB_BUCKET_DIR").value_or("");
    if (!c.backup_dir.empty() && !c.backup_s3_bucket.empty()) {
        return std::string(
            "KYTHIRA_DYNAMODB_BACKUP_DIR and KYTHIRA_DYNAMODB_BACKUP_S3_BUCKET are both set; "
            "choose one");
    }
    if (auto e = gateway_detail::replica_peers_from_env(env, c)) {
        return *e;
    }
    if (auto e = gateway_detail::strong_from_env(env, c)) {
        return *e;
    }
    auto kms = encryption_settings_from_env(env);
    if (auto* e = std::get_if<std::string>(&kms)) {
        return *e;
    }
    c.kms = std::get<encryption_settings>(std::move(kms));
    return c;
}

/// Adapts the HTTPS server's request to the front end's.
[[nodiscard]] inline auto to_front_end_request(const https::request& req,
                                               const https::request_context& ctx)
    -> front_end_request {
    front_end_request r;
    r.method = std::string(req.method_string());
    const std::string_view target = req.target();
    const auto q = target.find('?');
    r.path = std::string(target.substr(0, q));
    if (q != std::string_view::npos) {
        r.query = std::string(target.substr(q + 1));
    }
    for (const auto& f : req) {
        r.headers.emplace_back(std::string(f.name_string()), std::string(f.value()));
    }
    r.body = req.body();
    r.source_ip = ctx.peer_address;
    r.secure = ctx.tls;
    return r;
}

/// Adapts the front end's response to the HTTPS server's.
[[nodiscard]] inline auto to_https_response(const aws_json::http_response& in, unsigned version)
    -> https::response {
    https::response res{static_cast<boost::beast::http::status>(in.status), version};
    for (const auto& [name, value] : in.headers) {
        res.set(name, value);
    }
    res.body() = in.body;
    res.prepare_payload();
    return res;
}

namespace gateway_detail {

/// The relay a gateway without the front_end role hands its calls through
/// (task 5): to `cluster.front_end_nodes`, over the forward channel's
/// client, signed with the forward secret.
[[nodiscard]] inline auto make_front_end_relay(const gateway_config& cfg,
                                               relay_transport transport = {})
    -> std::unique_ptr<front_end_relay> {
    if (!transport) {
        auto client = std::make_shared<forward_client>(
            forward_client_config{.secret = cfg.cluster.forward_secret,
                                  .tls = !cfg.http.insecure_plaintext,
                                  .ca_path = cfg.cluster.forward_ca_path,
                                  .timeout = std::chrono::milliseconds{20000}},
            std::map<std::string, forward_peer>{});
        transport = [client](const forward_peer& peer, std::string_view path,
                             const std::string& body) { return client->post(peer, path, body); };
    }
    return std::make_unique<front_end_relay>(
        front_end_relay_options{.front_ends = cfg.cluster.front_end_nodes}, std::move(transport));
}

/// A plain-text answer.
[[nodiscard]] inline auto text_reply(boost::beast::http::status status, unsigned version,
                                     std::string body) -> https::response {
    https::response res{status, version};
    res.set(boost::beast::http::field::content_type, "text/plain");
    res.body() = std::move(body);
    res.prepare_payload();
    return res;
}

/// The handoff's "did not run here" answer: the gateway tries another
/// front end.
[[nodiscard]] inline auto not_executed_reply(unsigned version, std::string why) -> https::response {
    auto res =
        text_reply(boost::beast::http::status::service_unavailable, version, std::move(why) + "\n");
    res.set(handoff::k_not_executed_header, "1");
    return res;
}

/// Counts a request for as long as it is answered.
class in_flight_count {
public:
    explicit in_flight_count(std::atomic<std::uint64_t>& n) : _n(n) {
        _n.fetch_add(1, std::memory_order_acq_rel);
    }
    in_flight_count(const in_flight_count&) = delete;
    auto operator=(const in_flight_count&) -> in_flight_count& = delete;
    in_flight_count(in_flight_count&&) = delete;
    auto operator=(in_flight_count&&) -> in_flight_count& = delete;
    ~in_flight_count() { _n.fetch_sub(1, std::memory_order_acq_rel); }

private:
    std::atomic<std::uint64_t>& _n;
};

/// Waits until `n` is at most `floor` or `bound` passes; whether it got
/// there.
[[nodiscard]] inline auto await_in_flight(const std::atomic<std::uint64_t>& n, std::uint64_t floor,
                                          std::chrono::milliseconds bound) -> bool {
    const auto until = std::chrono::steady_clock::now() + bound;
    while (n.load(std::memory_order_acquire) > floor) {
        if (std::chrono::steady_clock::now() >= until) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return true;
}

/// A gateway without its front end's half of a request (task 5): SigV4
/// and framing here, the rest on a front end through `relay`.
/// DescribeEndpoints is the gateway's to answer (Requirement 4.3: it names
/// the gateway layer's endpoint), so it runs here.
template<typename FrontEnd>
[[nodiscard]] auto relay_call(FrontEnd& front, front_end_relay& relay, const front_end_request& in,
                              unsigned version,
                              const std::function<void(bool, std::string_view)>& log)
    -> https::response {
    auto call = front.authenticate(in, /*check_body=*/true);
    if (auto* fault = std::get_if<aws_json::http_response>(&call)) {
        return to_https_response(*fault, version);
    }
    auto& authenticated = std::get<authenticated_call>(call);
    if (detail::header_value(in, "x-amz-target").ends_with(".DescribeEndpoints")) {
        return to_https_response(front.execute(authenticated), version);
    }
    if (auto answer = relay.relay(authenticated)) {
        return to_https_response(*answer, version);
    }
    if (log) {
        log(true,
            "request " + authenticated.request_id + ": no front end answered; InternalServerError");
    }
    return to_https_response(front.internal_error(authenticated), version);
}

}  // namespace gateway_detail

/// The front end and handlers over one backend, served over HTTPS.
template<dynamo_backend Backend> class gateway {
public:
    using authorizer = aws_auth::static_or_iam_authorizer;

    /// Throws `std::invalid_argument` on a bad key table.
    /// Ops forwarded to this node's strong host (task 27), served at
    /// `k_strong_forward_path` with the strong secret. Set before `start`.
    auto set_strong_ops(std::function<std::string(std::string_view)> serve) -> void {
        _strong_ops = std::move(serve);
    }

    gateway(gateway_config config, Backend& backend,
            std::function<void(bool, std::string_view)> log = {})
        : _config(std::move(config)),
          _auth(_config.keys, _config.front.partition),
          _guard(_config.data_dir.empty()
                     ? nullptr
                     : std::make_unique<disk_guard>(_config.data_dir, _config.disk_floor_bytes)),
          _backend(backend),
          _keys(_config.encryption),
          _key_refresher(backend, _keys, _config.key_ring),
          _key_watch(backend, _keys, _config.key_ring),
          _tables(backend),
          _items(backend, _guard.get()),
          _queries(backend),
          _batches(backend, _guard.get()),
          _transactions(backend, _guard.get()),
          _ttl(backend),
          _partiql(backend, _items, _queries, _transactions),
          _streams(backend),
          _destinations(backend),
          _backups(backend, nullptr),
          _pitr(backend, nullptr),
          _jobs(backend, nullptr, nullptr),
          _bulk(backend, nullptr, nullptr),
          _policies(backend),
          _insights(backend),
          _vectors(backend),
          _receiver(backend),
          _log(std::move(log)) {
        _auth.register_service(dynamodb_static_roles());
        _auth.set_mode(_config.auth, _config.iam);
    }

    gateway(const gateway&) = delete;
    auto operator=(const gateway&) -> gateway& = delete;
    gateway(gateway&&) = delete;
    auto operator=(gateway&&) -> gateway& = delete;
    ~gateway() { stop(); }

    /// Binds and starts serving. Throws when the listener or TLS setup
    /// fails.
    void start() {
        if (const auto both = _auth.conflicting_keys(); !both.empty()) {
            std::string ids;
            for (const auto& id : both) {
                ids += (ids.empty() ? "" : ", ") + id;
            }
            throw std::invalid_argument("KYTHIRA_DYNAMODB_AUTH=both: IAM also has the static key " +
                                        ids + "; remove it from one of them");
        }
        _server = std::make_unique<https::server>(
            _config.http,
            [this](const https::request& req, const https::request_context& ctx) {
                return handle(req, ctx);
            },
            _log);
        _server->start();
        auto front = _config.front;
        if (front.advertised_endpoint.empty()) {
            front.advertised_endpoint = "localhost:" + std::to_string(_server->port());
        }
        // The operator's log names the account (task 28); the client's
        // answer never does.
        front.on_internal_error = [this](const internal_error_report& r) {
            if (_log) {
                _log(true, std::string(r.operation) + " answered InternalServerError to account " +
                               std::string(r.account) + " (" + std::string(r.principal) +
                               ", request " + std::string(r.request_id) +
                               "): " + std::string(r.what));
            }
        };
        front.namespaced = [this] { return _namespaced.load(std::memory_order_acquire); };
        _front = std::make_unique<front_end<authorizer>>(std::move(front), _auth);
        if (_config.roles.has(kythira::layers::role::gateway) &&
            !_config.roles.has(kythira::layers::role::front_end)) {
            _relay = gateway_detail::make_front_end_relay(_config, std::move(_relay_transport));
        }
        if (_config.auth != auth_mode::static_keys) {
            // IAM evaluates resource policies and tag conditions, so it
            // gets each resource's (task 28); without this lookup no
            // resource policy could ever let another account in.
            _front->set_resource_lookup(resource_lookup_for(
                _backend, [this] { return _namespaced.load(std::memory_order_acquire); }));
        }
        _items.set_compat_profile(_config.compat);
        _queries.set_compat_profile(_config.compat);
        _batches.set_compat_profile(_config.compat);
        _transactions.set_compat_profile(_config.compat);
        _ttl.set_compat_profile(_config.compat);
        _tables.register_with(*_front);
        _items.register_with(*_front);
        _queries.register_with(*_front);
        _batches.register_with(*_front);
        _transactions.register_with(*_front);
        _ttl.register_with(*_front);
        _partiql.register_with(*_front);
        _streams.register_with(*_front);
        _destinations.register_with(*_front);
        // The static-key authorizer has no resource policies, so no lookup
        // feeds it them; with IAM, start() sets `resource_lookup_for()`.
        _policies.register_with(*_front);
        _insights.register_with(*_front);
        _vectors.register_with(*_front);
        _peers = _config.peers;
        if (!_peers) {
            _peers = std::make_shared<peer_set>();
            for (const auto& p : _config.replica_peers) {
                _peers->add(p.region, http_replication_send(p));
            }
        }
        _tables.set_table_keys(&_keys);
        _tables.set_peers([peers = _peers](std::string_view r) { return peers->has(r); });
        // DeleteTable of a replica runs on any front end, so it asks a peer
        // to drop the replica directly rather than through the replicator,
        // which only nodes with the data role have (data_workers.hpp).
        _tables.set_peer_leave(
            [peers = _peers](const table_descriptor& d, const std::string& region) {
                return ask_replica_to_leave(peers.get(), d, region);
            });
        if constexpr (k_routes_strong) {
            // Multi-region strong consistency (task 27).
            if (_backend.has_strong()) {
                _tables.set_strong_regions(_config.strong.regions());
            }
        }
        _receiver.set_table_keys(&_keys);
        _receiver.register_with(*_front);
        auto store = _config.backups;
        if (!store && !_config.backup_dir.empty()) {
            store = std::make_shared<directory_backup_store>(_config.backup_dir);
        }
        _backups.set_store(store);
        _backups.set_table_keys(&_keys);
        _backups.on_created([this] {
            if (_workers) {
                _workers->backup_created();
            }
        });
        _backups.register_with(*_front);
        _pitr.set_store(store);
        _pitr.set_table_keys(&_keys);
        _pitr.on_changed([this] {
            if (_workers) {
                _workers->pitr_changed();
            }
        });
        _pitr.register_with(*_front);
        auto buckets = _config.buckets;
        if (!buckets && !_config.bucket_dir.empty()) {
            buckets = directory_buckets(_config.bucket_dir);
        } else if (!buckets && !_config.backup_dir.empty()) {
            buckets = directory_buckets(std::filesystem::path(_config.backup_dir) / "buckets");
        }
        _jobs.set_store(store);
        _jobs.set_table_keys(&_keys);
        _jobs.set_buckets(buckets);
        _jobs.on_started([this] {
            if (_workers) {
                _workers->job_started();
            }
        });
        _jobs.register_with(*_front);
        _bulk.set_store(store);
        _bulk.set_buckets(buckets);
        _bulk.on_started([this] {
            if (_workers) {
                _workers->bulk_started();
            }
        });
        _bulk.register_with(*_front);
        _key_watch.inaccessible_after_ms = _config.kms_inaccessible_after_ms;
        // The leader-side workers (data_workers.hpp) run only with the data
        // role (.kiro/specs/dynamodb-independent-layers/ task 2): a front end
        // without it runs none, and its hints above go nowhere, since the
        // data node's next pass finds the work anyway.
        // A backend with no replica (`remote_backend`, task 4) never has
        // the data role.
        if constexpr (k_holds_data) {
            start_workers(store, buckets);
        }
        _ready.store(true);
        _stopping = false;
        if (_workers) {
            _workers->start();
        }
        if (_config.key_ring && _keys.configured()) {
            _key_thread = std::thread([this] { key_loop(); });
        }
    }

    /// Whether this gateway's node runs the leader-side workers: only with
    /// the data role.
    [[nodiscard]] auto runs_workers() const -> bool { return _workers && _workers->running(); }

private:
    void start_workers(const std::shared_ptr<backup_store>& store, const bucket_resolver& buckets) {
        if (_config.roles.has(kythira::layers::role::data) && !_workers) {
            data_worker_settings<Backend> w;
            w.compat = _config.compat;
            w.region = _config.front.region;
            w.store = store;
            w.buckets = buckets;
            w.kinesis = _config.kinesis.configured() ? _config.kinesis : kinesis_sink_from_env();
            w.peers = _peers.get();
            w.vectors = &_vectors.registry();
            if constexpr (k_routes_strong) {
                if (_backend.has_strong()) {
                    w.strong_region_voters = _config.strong.voters_in(_config.front.region);
                }
            }
            w.names_settled = [this] { return _ready.load() && settle_namespaces(); };
            if (_keys.configured()) {
                // Backups and point-in-time archives of encrypted tables are
                // sealed under keys derived from their table keys (KMS task
                // 17).
                w.archive_keys = [this](const table_descriptor& d) {
                    auto key = _keys.open(d, _config.front.partition);
                    auto out = std::make_shared<const archive_key>(key);
                    OPENSSL_cleanse(key.data(), key.size());
                    return out;
                };
            }
            // Exports with S3SseKmsKeyId, and imports of what they wrote
            // (Requirement 12.9); an AWS S3 bucket needs no provider.
            w.object_keys = [this](const std::string& account, const std::string& partition) {
                return object_keys_of(_keys, account, partition);
            };
            // Sealed tables' keys checked, clear tables that gained a key
            // re-sealed (KMS task 16).
            w.table_keys = [this] { (void)_key_watch.pass(_backend.now_ms()); };
            _workers = std::make_unique<data_workers<Backend>>(_backend, std::move(w), _log);
        }
    }

public:
    /// Checks callers of the internal routes by layer identity
    /// (`route_guard_options_for`, Requirement 8.1). Unset, the forward
    /// secret admits them, as before. Set before `start`.
    void set_layer_guard(std::shared_ptr<const kythira::layers::route_guard> guard) {
        _layer_guard = std::move(guard);
    }

    /// How a gateway without the front_end role reaches the front ends;
    /// unset, the forward channel's client. For tests. Set before `start`.
    void set_relay_transport(relay_transport transport) { _relay_transport = std::move(transport); }

    /// Answers the live migration calls (task 7): `op` is the path after
    /// `k_migration_admin_prefix`, the request already checked against the
    /// forward secret.
    using admin_handler =
        std::function<https::response(const https::request&, std::string_view op)>;
    void set_admin_handler(admin_handler h) {
        const std::lock_guard lock(_admin_mu);
        _admin = std::move(h);
    }

    /// Why this node should not take traffic, or none (task 6: a change log
    /// volume that does not answer, or that the catalog moved): `GET /`
    /// answers 503 with it. Set before `start`.
    void set_health_check(std::function<std::optional<std::string>()> check) {
        _health_check = std::move(check);
    }

    /// Begins draining (task 5): `GET /` answers 503, every answer closes
    /// its connection, handoffs are answered as not executed and the
    /// listener stops accepting. Idempotent.
    void begin_drain() {
        if (_draining.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        if (_log) {
            _log(false, "draining: no new connections, requests in flight get " +
                            std::to_string(_config.cluster.drain_timeout.count()) + " ms");
        }
        if (_server) {
            _server->stop_accepting();
        }
    }

    [[nodiscard]] auto draining() const noexcept -> bool {
        return _draining.load(std::memory_order_acquire);
    }

    /// Requests being answered now.
    [[nodiscard]] auto in_flight() const noexcept -> std::uint64_t {
        return _in_flight.load(std::memory_order_acquire);
    }

    /// Drains, then waits for requests in flight, up to the drain timeout
    /// (`KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS`). Whether they all finished.
    auto drain() -> bool {
        begin_drain();
        return gateway_detail::await_in_flight(_in_flight, 0, _config.cluster.drain_timeout);
    }

    /// The relay of a gateway without the front_end role; null otherwise.
    [[nodiscard]] auto relay() const -> const front_end_relay* { return _relay.get(); }

    void stop() {
        if (_workers) {
            _workers->stop();
        }
        {
            const std::lock_guard lock(_sweep_mu);
            _stopping = true;
        }
        _sweep_cv.notify_all();
        if (_key_thread.joinable()) {
            _key_thread.join();
        }
        if (_server) {
            _server->stop();
        }
        _ready.store(false);
    }

    [[nodiscard]] auto port() const -> std::uint16_t { return _server ? _server->port() : 0; }

    /// One request; public so tests can call it without a socket.
    auto handle(const https::request& req, const https::request_context& ctx) -> https::response {
        const gateway_detail::in_flight_count counted(_in_flight);
        auto res = answer(req, ctx);
        if (draining()) {
            res.keep_alive(false);
        }
        return res;
    }

private:
    auto answer(const https::request& req, const https::request_context& ctx) -> https::response {
        namespace http = boost::beast::http;
        const std::string_view target(req.target().data(), req.target().size());
        if (req.method() == http::verb::get && target == "/") {
            if (draining()) {
                auto res = gateway_detail::text_reply(http::status::service_unavailable,
                                                      req.version(), "draining\n");
                res.set(k_roles_header, _config.roles.to_string());
                return res;
            }
            if (_health_check) {
                if (auto why = _health_check()) {
                    auto res =
                        gateway_detail::text_reply(http::status::service_unavailable, req.version(),
                                                   "unhealthy: " + *why + "\n");
                    res.set(k_roles_header, _config.roles.to_string());
                    return res;
                }
            }
            https::response res{http::status::ok, req.version()};
            res.set(http::field::content_type, "text/plain");
            res.body() = "healthy: dynamodb." + _config.front.region + ".amazonaws.com ";
            res.set(k_roles_header, _config.roles.to_string());
            res.prepare_payload();
            return res;
        }
        if (target == handoff::k_drain_path) {
            return drain_request(req);
        }
        if (target.starts_with(k_migration_admin_prefix)) {
            return admin_request(req, target);
        }
        // Layer identities, when the cluster uses them (Requirement 8.1):
        // a refused caller never reaches the route.
        std::optional<kythira::layers::verdict> verdict;
        if (_layer_guard) {
            verdict = _layer_guard->check(req, ctx);
            if (!verdict->permitted()) {
                return gateway_detail::text_reply(http::status::forbidden, req.version(),
                                                  verdict->reason + "\n");
            }
        }
        const bool by_identity =
            verdict && verdict->kind != kythira::layers::verdict_kind::not_internal;
        if (target.starts_with(handoff::k_prefix)) {
            return handoff_call(req, by_identity);
        }
        if constexpr (!serves_ops) {
            // A front end without the data role serves no forwarded op, so
            // it says so at once. Peers still dial it as a voter when it
            // was one: the route rows a front end is given keep an
            // evacuated, released node among the voters (the map lags the
            // membership), and its peer-gateway address is now this front
            // end. Answered past the check below instead, the op waited
            // on `settle_namespaces`, whose lock is held across a catalog
            // call that, on this node, is itself sent to that address: the
            // first catalog call of a front end recreated without data
            // stalled every request on it for the forward timeout (20 s),
            // and every peer that sent it an op lost the answer
            // (run_migration.sh, "clients on ddb-1, a front end without
            // data", then "data apart: ddb-3 down"). A refusal moves the
            // sender to the next node in milliseconds.
            if (target == k_forward_path) {
                auto res = gateway_detail::text_reply(
                    http::status::not_found, req.version(),
                    "this node holds no replica (roles " + _config.roles.to_string() + ")\n");
                res.set(k_roles_header, _config.roles.to_string());
                return res;
            }
        }
        if (!_ready.load() || !settle_namespaces()) {
            https::response res{http::status::service_unavailable, req.version()};
            res.prepare_payload();
            return res;
        }
        if constexpr (serves_ops) {
            if (target == k_forward_path && by_identity) {
                // The guard admitted it (a layer identity, or the forward
                // secret it checked itself).
                https::response res{http::status::ok, req.version()};
                res.set(http::field::content_type, "application/octet-stream");
                res.body() = _backend.serve(req.body());
                res.prepare_payload();
                return res;
            }
            if (target == k_forward_path && !_config.cluster.forward_secret.empty()) {
                return forwarded(req, _config.cluster.forward_secret,
                                 [this](std::string_view op) { return _backend.serve(op); });
            }
        }
        if (req.target() == k_strong_forward_path && _strong_ops &&
            !_config.strong.forward_secret.empty()) {
            return forwarded(req, _config.strong.forward_secret, _strong_ops);
        }
        if (!_config.roles.has(kythira::layers::role::gateway)) {
            // A data node (KYTHIRA_DYNAMODB_ROLES=data,segments) listens only
            // for the ops other voters forward; a client sent here is
            // misconfigured, so say so instead of letting the SDK retry.
            https::response res{http::status::not_found, req.version()};
            res.set(http::field::content_type, "text/plain");
            res.set(k_roles_header, _config.roles.to_string());
            res.body() = "this node runs no DynamoDB gateway (roles " + _config.roles.to_string() +
                         "); send requests to a gateway\n";
            res.prepare_payload();
            return res;
        }
        if (_relay) {
            return relayed(to_front_end_request(req, ctx), req.version());
        }
        return to_https_response(_front->handle(to_front_end_request(req, ctx)), req.version());
    }

    /// A gateway without its front end (task 5): SigV4 and framing here,
    /// the rest on a front end. DescribeEndpoints is the gateway's to
    /// answer (Requirement 4.3), so it runs here.
    auto relayed(const front_end_request& in, unsigned version) -> https::response {
        return gateway_detail::relay_call(*_front, *_relay, in, version, _log);
    }

    /// A gateway's handoff (task 5): admitted by layer identity (the guard
    /// already checked it) or, without a guard, by the forward secret over
    /// the path and body; run here unless this node cannot.
    auto handoff_call(const https::request& req, bool by_identity) -> https::response {
        namespace http = boost::beast::http;
        const std::string_view target(req.target().data(), req.target().size());
        if (!by_identity &&
            !(_layer_guard == nullptr &&
              handoff::signed_by_secret(req, target, _config.cluster.forward_secret))) {
            return gateway_detail::text_reply(http::status::forbidden, req.version(), "refused\n");
        }
        if (req.method() != http::verb::post || target != handoff::k_call_path) {
            return gateway_detail::text_reply(http::status::not_found, req.version(),
                                              "not found\n");
        }
        if (!_config.roles.has(kythira::layers::role::front_end)) {
            return gateway_detail::not_executed_reply(
                req.version(),
                "this node runs no DynamoDB front end (roles " + _config.roles.to_string() + ")");
        }
        if (draining()) {
            return gateway_detail::not_executed_reply(req.version(), "draining");
        }
        if (!_ready.load() || !settle_namespaces()) {
            return gateway_detail::not_executed_reply(req.version(), "not ready");
        }
        auto call = handoff::decode_call(req.body());
        if (!call) {
            return gateway_detail::text_reply(http::status::bad_request, req.version(),
                                              "malformed call\n");
        }
        https::response res{http::status::ok, req.version()};
        res.set(http::field::content_type, "application/octet-stream");
        res.body() = handoff::encode_answer(_front->execute(*call));
        res.prepare_payload();
        return res;
    }

    /// `POST k_migration_admin_prefix<op>` (task 7), signed with the
    /// forward secret over the path and body, handed to the node's
    /// migration admin; 404 on a node that has none (no data role).
    auto admin_request(const https::request& req, std::string_view target) -> https::response {
        namespace http = boost::beast::http;
        if (req.method() != http::verb::post ||
            !handoff::signed_by_secret(req, target, _config.cluster.forward_secret)) {
            return gateway_detail::text_reply(http::status::forbidden, req.version(), "refused\n");
        }
        admin_handler handler;
        {
            const std::lock_guard lock(_admin_mu);
            handler = _admin;
        }
        if (!handler) {
            return gateway_detail::text_reply(http::status::not_found, req.version(),
                                              "this node runs no migration calls\n");
        }
        return handler(req, target.substr(k_migration_admin_prefix.size()));
    }

    /// `POST k_drain_path`, signed with the forward secret over the path.
    auto drain_request(const https::request& req) -> https::response {
        namespace http = boost::beast::http;
        if (req.method() != http::verb::post ||
            !handoff::signed_by_secret(req, handoff::k_drain_path,
                                       _config.cluster.forward_secret)) {
            return gateway_detail::text_reply(http::status::forbidden, req.version(), "refused\n");
        }
        begin_drain();
        return gateway_detail::text_reply(http::status::accepted, req.version(), "draining\n");
    }

    /// Whether the catalog's table naming is known (task 28): per-account
    /// names when the catalog records an owner, turning them on first when
    /// `namespaces` is set. Until it is known nothing is served, since a
    /// name would mean a different table under the wrong naming. Retried at
    /// most every 200 ms while the backend has no leader.
    auto settle_namespaces() -> bool {
        if (_namespaces_settled.load(std::memory_order_acquire)) {
            return true;
        }
        const std::lock_guard lock(_namespaces_mu);
        if (_namespaces_settled.load(std::memory_order_relaxed)) {
            return true;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now < _namespaces_next_try) {
            return false;
        }
        _namespaces_next_try = now + std::chrono::milliseconds{200};
        try {
            auto marker = _backend.describe(catalog_detail::k_namespace_probe);
            if (!marker && _config.namespaces) {
                catalog_command c;
                c.op = catalog_command::kind::qualify_tables;
                c.table.name = _config.front.account;
                (void)_backend.catalog(c);
                marker = _backend.describe(catalog_detail::k_namespace_probe);
                if (!marker) {
                    return false;
                }
                if (_log) {
                    _log(false, "per-account tables on; existing tables belong to " +
                                    _config.front.account);
                }
            }
            if (marker && !_config.namespaces) {
                if (_log) {
                    _log(true, "the catalog has per-account tables (owner of older tables " +
                                   marker->name.substr(0, marker->name.size() - 1) +
                                   "): set KYTHIRA_DYNAMODB_NAMESPACES=on; serving nothing");
                }
                _namespaces_next_try = now + std::chrono::seconds{10};
                return false;
            }
            if (!settle_strong_namespaces(marker, now)) {
                return false;
            }
            _namespaced.store(marker.has_value(), std::memory_order_release);
            _namespaces_settled.store(true, std::memory_order_release);
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    /// The strong catalog (task 27) follows the region's: it is shared by
    /// the three regions, and its names must be the regions' catalog names
    /// for the strong worker to match them. The first region to settle
    /// moves the strong catalog's older tables to the same owner as its
    /// own. A strong catalog with per-account tables and a region without
    /// them, or with another owner, serves nothing: the names would not
    /// meet.
    auto settle_strong_namespaces(const std::optional<table_descriptor>& marker,
                                  std::chrono::steady_clock::time_point now) -> bool {
        if constexpr (k_routes_strong) {
            if (!_backend.has_strong()) {
                return true;
            }
            auto& strong = _backend.strong();
            auto shared = strong.describe(catalog_detail::k_namespace_probe);
            if (!shared && marker) {
                catalog_command c;
                c.op = catalog_command::kind::qualify_tables;
                c.table.name = marker->name.substr(0, marker->name.size() - 1);
                (void)strong.catalog(c);
                shared = strong.describe(catalog_detail::k_namespace_probe);
                if (!shared) {
                    return false;
                }
                if (_log) {
                    _log(false,
                         "per-account tables on in the strong catalog; existing strong "
                         "tables belong to " +
                             c.table.name);
                }
            }
            const auto owner = [](const table_descriptor& d) {
                return d.name.substr(0, d.name.size() - 1);
            };
            if (shared && (!marker || shared->name != marker->name)) {
                if (_log) {
                    _log(true, "the strong catalog has per-account tables (owner of older tables " +
                                   owner(*shared) + ") but this region " +
                                   (marker ? "gives older tables to " + owner(*marker)
                                           : std::string("has none")) +
                                   ": every region needs KYTHIRA_DYNAMODB_NAMESPACES=on and the "
                                   "same KYTHIRA_DYNAMODB_ACCOUNT_ID; serving nothing");
                }
                _namespaces_next_try = now + std::chrono::seconds{10};
                return false;
            }
        } else {
            (void)marker;
            (void)now;
        }
        return true;
    }

    /// Keeps the node's table key ring filled (KMS task 16), on every node:
    /// what a replica asked for at once, every sealed table's key now and
    /// then. A slow key provider delays only this thread.
    void key_loop() {
        constexpr auto k_full_pass = std::chrono::seconds{30};
        auto next_full = std::chrono::steady_clock::now();
        // The reason last logged per failing table, so a provider that
        // keeps refusing is logged once per new reason, not every pass.
        std::map<std::uint64_t, std::string> logged;
        std::unique_lock lock(_sweep_mu);
        while (!_stopping) {
            lock.unlock();
            const auto now = std::chrono::steady_clock::now();
            const bool all = now >= next_full;
            try {
                (void)_key_refresher.pass(all, _backend.now_ms());
                if (all) {
                    next_full = now + k_full_pass;
                }
                log_key_failures(logged);
            } catch (const std::exception& e) {
                // No catalog leader yet, or a timeout: the next pass
                // starts over.
                if (_log) {
                    _log(true, std::string("table keys: ") + e.what());
                }
            }
            lock.lock();
            _sweep_cv.wait_for(lock, std::chrono::milliseconds{250}, [this] { return _stopping; });
        }
    }

    /// Logs why each table's key could not be opened, when the reason is
    /// new, and once more when it opens again. Without it a replica only
    /// says the key "is not available on this node", and an operator
    /// cannot tell a refusing key policy from a slow or unreachable KMS.
    void log_key_failures(std::map<std::uint64_t, std::string>& logged) {
        if (!_log) {
            return;
        }
        const auto failing = _key_refresher.failing();
        for (auto it = logged.begin(); it != logged.end();) {
            if (!failing.contains(it->first)) {
                _log(false,
                     "table keys: the key of table " + std::to_string(it->first) + " opens again");
                it = logged.erase(it);
            } else {
                ++it;
            }
        }
        for (const auto& [id, since] : failing) {
            (void)since;
            auto why = _key_refresher.last_error(id);
            auto& last = logged[id];
            if (why != last) {
                _log(true, "table keys: the key of table " + std::to_string(id) +
                               " cannot be opened: " + why);
                last = std::move(why);
            }
        }
    }

    /// Whether the backend holds the data itself; `remote_backend` (a front
    /// end without the data role) does not.
    static constexpr bool k_holds_data = !requires { Backend::k_no_replica; };

    /// A `raft_backend`, which runs ops peers forward to this node.
    static constexpr bool serves_ops = requires(Backend& b, std::string_view op) {
        { b.serve(op) } -> std::same_as<std::string>;
    };

    /// A peer's op: refused unless it carries a fresh, valid MAC.
    auto forwarded(const https::request& req, const std::string& secret,
                   const std::function<std::string(std::string_view)>& serve) -> https::response {
        namespace http = boost::beast::http;
        const auto now =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::system_clock::now().time_since_epoch())
                                           .count());
        const auto time = req.find(k_forward_time_header);
        const auto mac = req.find(k_forward_mac_header);
        if (req.method() != http::verb::post || time == req.end() || mac == req.end() ||
            !forward_authentic(secret, time->value(), mac->value(), req.body(), now)) {
            https::response res{http::status::forbidden, req.version()};
            res.prepare_payload();
            return res;
        }
        https::response res{http::status::ok, req.version()};
        res.set(http::field::content_type, "application/octet-stream");
        res.body() = serve(req.body());
        res.prepare_payload();
        return res;
    }

    gateway_config _config;
    /// Runs ops strong voters forward to this node (task 27); empty
    /// without a strong host.
    std::function<std::string(std::string_view)> _strong_ops;
    authorizer _auth;
    std::unique_ptr<disk_guard> _guard;
    Backend& _backend;
    /// Table keys (KMS task 16), from `gateway_config::encryption`.
    table_keys _keys;
    table_key_refresher<Backend> _key_refresher;
    table_key_watch<Backend> _key_watch;
    table_api<Backend> _tables;
    item_api<Backend> _items;
    query_api<Backend> _queries;
    batch_api<Backend> _batches;
    txn_api<Backend> _transactions;
    ttl_api<Backend> _ttl;
    partiql_api<Backend> _partiql;
    streams_api<Backend> _streams;
    kinesis_destination_api<Backend> _destinations;
    backup_api<Backend> _backups;
    pitr_api<Backend> _pitr;
    export_import_api<Backend> _jobs;
    bulk_put_api<Backend> _bulk;
    resource_policy_api<Backend> _policies;
    insights_api<Backend> _insights;
    vector_search_api<Backend> _vectors;
    std::shared_ptr<peer_set> _peers;
    replication_receiver<Backend> _receiver;
    /// A backend with a strong host (`routed_backend`, task 27).
    static constexpr bool k_routes_strong = requires(Backend& b) {
        { b.has_strong() } -> std::same_as<bool>;
    };
    std::function<void(bool, std::string_view)> _log;
    std::unique_ptr<front_end<authorizer>> _front;
    std::shared_ptr<const kythira::layers::route_guard> _layer_guard;
    relay_transport _relay_transport;
    /// A gateway without the front_end role hands calls through it.
    std::unique_ptr<front_end_relay> _relay;
    std::atomic<bool> _draining{false};
    std::mutex _admin_mu;
    admin_handler _admin;
    std::function<std::optional<std::string>()> _health_check;
    std::atomic<std::uint64_t> _in_flight{0};
    std::unique_ptr<https::server> _server;
    std::atomic<bool> _ready{false};
    std::atomic<bool> _namespaced{false};
    std::atomic<bool> _namespaces_settled{false};
    std::mutex _namespaces_mu;
    std::chrono::steady_clock::time_point _namespaces_next_try{};
    /// The table key ring's refresher (`key_loop`).
    std::mutex _sweep_mu;
    std::condition_variable _sweep_cv;
    bool _stopping = false;
    std::thread _key_thread;
    /// Destroyed first: its thread calls back into the members above.
    std::unique_ptr<data_workers<Backend>> _workers;
};

}  // namespace kythira::dynamodb
