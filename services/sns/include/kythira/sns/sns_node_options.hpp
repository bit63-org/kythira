// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_node_options.hpp
/// @brief `sns_node`'s settings from its environment
///        (`.kiro/specs/sns-compatible-notifications/` task 9).
///
// clang-format off
/// | Variable | Default | Meaning |
/// |---|---|---|
/// | `SNS_LISTEN` | `0.0.0.0:9911` | the API listener, `host:port` (port 0 picks one) |
/// | `SNS_TLS_CERT`, `SNS_TLS_KEY` | | the listener's certificate chain and key |
/// | `SNS_ALLOW_PLAINTEXT` | off | serve HTTP instead of HTTPS (development only) |
/// | `SNS_ENDPOINT` | `http(s)://localhost:<port>` | the public URL that `SubscribeURL`, `UnsubscribeURL` and `SigningCertURL` name |
/// | `SNS_REGION` | `us-east-1` | the region SigV4 scopes and ARNs name |
/// | `SNS_PARTITION` | `aws` | the ARN partition |
/// | `SNS_STATIC_KEYS_FILE` | required | static access keys (core's `static_keys_file.hpp`) |
/// | `SNS_SIGNING_KEY_FILE`, `SNS_SIGNING_CERT_FILE` | | the message-signing key and its certificate, PEM (`doc/signatures.md`); both or neither. Without them a node alone generates a key at start, and nodes with `SNS_FORWARD_SECRET` share one sealed in the topic state (`sns_signing_share.hpp`) |
/// | `SNS_SIGNING_KEY_ROTATE_DAYS` | 0 | with a shared key: how many days a key signs before the next is made; 0 never rotates, else at least 7 |
/// | `SNS_HTTP_CA` | system store | the roots HTTPS subscription endpoints must chain to |
/// | `SNS_SQS_ENDPOINT` | | Kythira SQS's API, `scheme://host[:port]`, for every queue not in `SNS_AWS_SQS_ACCOUNTS` |
/// | `SNS_SQS_ACCESS_KEY_ID`, `SNS_SQS_SECRET_KEY_FILE` | | the key SNS signs those sends with |
/// | `SNS_SQS_CA` | system store | the roots Kythira SQS's certificate chains to |
/// | `SNS_AWS_SQS_ACCOUNTS` | | accounts whose queues are real Amazon SQS queues, comma-separated |
/// | `SNS_AWS_ACCESS_KEY_ID`, `SNS_AWS_SECRET_KEY_FILE`, `SNS_AWS_SESSION_TOKEN_FILE` | | the AWS credentials for those sends; required with `SNS_AWS_SQS_ACCOUNTS` |
/// | `SNS_SMTP_RELAY` | | `host:port` of the relay for `email` and `email-json`; unset turns email off |
/// | `SNS_SMTP_TLS` | `starttls` | `starttls`, `implicit` (port 465) or `none` |
/// | `SNS_SMTP_USERNAME`, `SNS_SMTP_PASSWORD_FILE` | | `AUTH PLAIN` |
/// | `SNS_SMTP_FROM` | `no-reply@sns.kythira` | the envelope sender and `From:` |
/// | `SNS_COMPAT` | | compatibility switches, `name=value` comma-separated (`sns_compat_profile.hpp`) |
/// | `SNS_MAX_BODY_BYTES` | 4194304 | the largest request body the listener reads |
/// | `SNS_DELIVERY_IDLE_MS` | 200 | how long the delivery thread waits after a pass that delivered nothing |
/// | `SNS_FORWARD_SECRET` | | the cluster's shared secret, at least 16 bytes: followers forward commands to the leader and fetch publish log segments from peers signed with it (`sns_forward.hpp`) |
/// | `KYTHIRA_SNS_ROLES` | `gateway,front_end,data,segments,delivery` | the layers this node runs: `gateway` takes clients' requests and checks their signatures, `front_end` runs the API, `data` holds a replica, `segments` holds publish logs (its own, or other data nodes' volumes), `delivery` runs delivery workers and holds the delivery credentials (`doc/configuration.md`) |
/// | `SNS_TOPIC_GROUPS` | 1 | how many Raft groups topics spread over (1 to 64), the same on every node; fixed when the data nodes form the cluster |
/// | `SNS_GROUP_REPLICAS` | 0 | voters each topic group forms with (0: every founding voter); fewer place each group on a rotating subset of the data nodes, which reach the others' groups over the network |
/// | `SNS_DATA_ENDPOINTS` | | base URLs of the data nodes' SNS listeners, comma-separated; required by a front end or delivery node without the `data` role |
/// | `SNS_FRONT_END_ENDPOINTS` | | base URLs of the front ends' SNS listeners, comma-separated; required by a gateway without the `front_end` role |
/// | `SNS_DELIVERY_ENDPOINTS` | | base URLs of the delivery nodes' SNS listeners, comma-separated; required by a front end without the `delivery` role, which hands them Subscribe's confirmations |
/// | `SNS_SEGMENT_NODES` | | `id=host:port[@group]`, comma-separated: the segment nodes; a data node without `segments` keeps its publish log in a volume on one of them (`doc/configuration.md`) |
/// | `SNS_MEMBERSHIP_INTERVAL_MS` | 5000 | how often a delivery node reports its backlog and latency to the delivery layer's member list and reads its drain state (`sns_delivery_membership.hpp`) |
/// | `SNS_PLACEMENT_GROUP` | | the placement group (zone, rack) a delivery node reports, which the capacity controller spreads members over |
/// | `KYTHIRA_SNS_CAPACITY` | | `delivery` runs the delivery layer's capacity loop on this data node while it leads the topic group (`sns_delivery_capacity.hpp`, `doc/configuration.md`) |
/// | `KYTHIRA_SNS_CAPACITY_DRY_RUN`, `_SCALE_IN` | on, on | decide and log but call no provider; allow removing members |
/// | `KYTHIRA_SNS_CAPACITY_MIN_MEMBERS`, `_MAX_MEMBERS` | 1, 0 | the layer's size bounds (0: three times the first size seen) |
/// | `KYTHIRA_SNS_CAPACITY_BACKLOG_HIGH`, `_LOW` | 1000, 100 | waiting messages per delivery node; a high of 0 turns it off |
/// | `KYTHIRA_SNS_CAPACITY_LATENCY_HIGH_MS`, `_LOW_MS` | 0, 0 | mean publish-to-delivery latency; a high of 0 turns it off |
/// | `KYTHIRA_SNS_CAPACITY_OVERLOAD_CPU` | 0.85 | CPU share at which a member counts as overloaded; 0 turns it off |
/// | `KYTHIRA_SNS_CAPACITY_SUSTAINED_MS`, `_SCALE_IN_SUSTAINED_MS`, `_COOLDOWN_MS`, `_DRAIN_DEADLINE_MS`, `_INTERVAL_MS` | 120000, 900000, 300000, 600000, 5000 | the controller's timing |
/// | `KYTHIRA_SNS_CAPACITY_DOCKER_URL`, `_IMAGE`, `_NETWORK`, `_CLUSTER`, `_NODE_PORT`, `_JOIN_ENV` | docker.sock | the Docker quorum manager: new delivery nodes' image, network, cluster label, Raft port (0: this node's) and `;`-separated `KEY=VALUE` environment |
/// | `SNS_KMS` | `off` | the key provider for SSE topics (`KmsMasterKeyId`): `off`, `local` (a shared passphrase), `aws` (AWS KMS) or `kythira` (a Kythira KMS); front ends seal, delivery nodes open (`sns_kms.hpp`) |
/// | `SNS_KMS_PASSPHRASE_FILE` | | `local`: the passphrase, shared by every front end and delivery node |
/// | `SNS_KMS_ENDPOINT`, `SNS_KMS_REGION`, `SNS_KMS_CA` | AWS's, `SNS_REGION`, system store | `aws` and `kythira`: where the KMS answers (`host:port`, required for `kythira`), its region and CA |
/// | `SNS_KMS_ACCESS_KEY_ID`, `SNS_KMS_SECRET_KEY_FILE`, `SNS_KMS_SESSION_TOKEN_FILE` | | `aws` and `kythira`: this node's credentials for the KMS |
/// | `SNS_TIER_BUCKET` | | data nodes: the bucket a FIFO topic's archive is tiered to (`sns_tiering.hpp`); unset keeps it on the nodes |
/// | `SNS_TIER_ENDPOINT`, `SNS_TIER_REGION`, `SNS_TIER_CA` | AWS S3's, `SNS_REGION`, system store | the S3-compatible object store, `http(s)://host[:port]`, its region and CA |
/// | `SNS_TIER_PREFIX` | | prepended to every object key |
/// | `SNS_TIER_ACCESS_KEY_ID`, `SNS_TIER_SECRET_KEY_FILE`, `SNS_TIER_SESSION_TOKEN_FILE` | | this node's credentials for the object store; required with `SNS_TIER_BUCKET` |
/// | `SNS_TIER_AFTER_HOURS` (or `_MS`) | 24 | tier sealed archive segments whose newest message is this old; 0 never tiers |
/// | `SNS_TIER_KEEP_FETCHED_MS`, `SNS_TIER_INTERVAL_MS` | 600000, 60000 | how long a copy a replay fetched back stays after its last read; how often the tiering pass runs |
/// | `SNS_IDENTITY_CLUSTER` | `default` | the cluster part of the layer identities this node accepts over TLS (`sns_layers.hpp`) |
// clang-format on
///
/// Everything is checked here, before a port is bound; a refusal names the
/// variable. Secrets are read from files, never from the environment.

#include <raft/layer_roles.hpp>
#include <raft/segment_volume_placement.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::sns {

/// The loop's settings (`KYTHIRA_SNS_CAPACITY_*`, `sns_node_options.hpp`).
struct delivery_capacity_options {
    /// `KYTHIRA_SNS_CAPACITY=delivery`; off runs no loop.
    bool _enabled = false;
    /// Decide, log and count, but call no provider. On unless
    /// `KYTHIRA_SNS_CAPACITY_DRY_RUN=false`.
    bool _dry_run = true;
    bool _scale_in = true;
    std::size_t _min_members = 1;
    /// 0: three times the first size the loop sees.
    std::size_t _max_members = 0;
    /// Waiting messages per serving member; a high of 0 turns it off.
    double _backlog_high = 1000.0;
    double _backlog_low = 100.0;
    /// Mean publish-to-delivery latency in ms; a high of 0 (the default)
    /// turns it off, since the right figure depends on the endpoints.
    double _latency_high_ms = 0.0;
    double _latency_low_ms = 0.0;
    /// CPU share at which a member counts as overloaded; 0 turns it off.
    double _overload_cpu = 0.85;
    std::chrono::milliseconds _sustained{std::chrono::minutes{2}};
    std::chrono::milliseconds _scale_in_sustained{std::chrono::minutes{15}};
    std::chrono::milliseconds _cooldown{std::chrono::minutes{5}};
    std::chrono::milliseconds _drain_deadline{std::chrono::minutes{10}};
    std::chrono::milliseconds _interval{std::chrono::seconds{5}};
    // ── docker ───────────────────────────────────────────────────────────────
    std::string _docker_url = "unix:///var/run/docker.sock";
    std::string _docker_image;
    std::string _docker_network;
    std::string _docker_cluster;
    /// The new machines' Raft port; 0 means this node's own.
    std::uint16_t _node_port = 0;
    /// `KEY=VALUE` entries every new machine gets, after KYTHIRA_NODE_ID
    /// (the delivery role, `SNS_DATA_ENDPOINTS`, the credentials' files).
    std::vector<std::string> _join_env;
};

/// The key provider for SSE (`KmsMasterKeyId` topics, `sns_sse.hpp`):
/// `SNS_KMS` and its settings (`sns_kms.hpp` builds it).
struct sns_kms_options {
    /// `off`, `local`, `aws` or `kythira`.
    std::string _provider = "off";
    /// `local`: the passphrase every front end and delivery node shares.
    std::string _passphrase_file;
    /// `aws`: `host:port` (default `kms.<region>.amazonaws.com:443`);
    /// `kythira`: `host:port` of a Kythira KMS, required.
    std::string _endpoint;
    /// Empty: `SNS_REGION`.
    std::string _region;
    std::string _ca;
    /// `aws` and `kythira`: this node's credentials for the KMS.
    std::string _access_key_id;
    std::string _secret_key_file;
    std::string _session_token_file;

    [[nodiscard]] auto enabled() const -> bool { return _provider != "off"; }
};

/// Where a FIFO topic's archive is tiered (`SNS_TIER_*`, data nodes).
struct sns_tier_options {
    /// Empty: no tiering.
    std::string _bucket;
    /// `http(s)://host[:port]`; empty is AWS S3 in `_region`.
    std::string _endpoint;
    /// Empty: `SNS_REGION`.
    std::string _region;
    std::string _ca;
    std::string _prefix;
    std::string _access_key_id;
    std::string _secret_key_file;
    std::string _session_token_file;
    std::int64_t _after_ms = std::int64_t{24} * 3600 * 1000;
    std::int64_t _keep_fetched_ms = std::int64_t{10} * 60 * 1000;
    std::int64_t _interval_ms = std::int64_t{60} * 1000;

    [[nodiscard]] auto enabled() const -> bool { return !_bucket.empty(); }
};

struct sns_node_options {
    std::string _listen_host = "0.0.0.0";
    std::uint16_t _listen_port = 9911;
    std::string _tls_cert_path;
    std::string _tls_key_path;
    bool _allow_plaintext = false;
    /// Empty: derived from the listener once its port is known.
    std::string _endpoint;
    std::string _region = "us-east-1";
    std::string _partition = "aws";
    std::string _static_keys_file;
    std::string _signing_key_file;
    std::string _signing_cert_file;
    /// Days a shared signing key signs before the next; 0 never rotates.
    std::uint64_t _signing_key_rotate_days = 0;
    std::string _http_ca;
    std::string _sqs_endpoint;
    std::string _sqs_access_key_id;
    std::string _sqs_secret_key_file;
    std::string _sqs_ca;
    std::vector<std::string> _aws_sqs_accounts;
    std::string _aws_access_key_id;
    std::string _aws_secret_key_file;
    std::string _aws_session_token_file;
    std::string _smtp_relay;
    /// `starttls`, `implicit` or `none`.
    std::string _smtp_tls = "starttls";
    std::string _smtp_username;
    std::string _smtp_password_file;
    std::string _smtp_from = "no-reply@sns.kythira";
    std::vector<std::pair<std::string, std::string>> _compat;
    std::uint64_t _max_body_bytes = std::uint64_t{4} * 1024 * 1024;
    std::uint64_t _delivery_idle_ms = 200;
    std::string _forward_secret;
    layers::role_set _roles{layers::role::gateway, layers::role::front_end, layers::role::data,
                            layers::role::segments, layers::role::delivery};
    /// `SNS_SEGMENT_NODES`: the segment nodes holding the publish log
    /// volumes of data nodes without `segments`.
    std::vector<segment_node_info> _segment_nodes;
    std::vector<std::string> _data_endpoints;
    /// `SNS_TOPIC_GROUPS`: the topic groups (`sns_topic_groups.hpp`).
    std::uint32_t _topic_groups = 1;
    /// `SNS_GROUP_REPLICAS`: each group's founding voters; 0 for all.
    std::uint32_t _group_replicas = 0;
    std::vector<std::string> _front_end_endpoints;
    std::vector<std::string> _delivery_endpoints;
    std::uint64_t _membership_interval_ms = 5000;
    std::string _placement_group;
    std::string _identity_cluster = "default";
    delivery_capacity_options _capacity;
    sns_kms_options _kms;
    sns_tier_options _tier;

    [[nodiscard]] auto has(layers::role r) const -> bool { return _roles.has(r); }
};

/// Reads one variable; nullopt when unset.
using sns_env = std::function<std::optional<std::string>(std::string_view)>;

namespace node_options_detail {

[[nodiscard]] inline auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    if (s.empty() || s.size() > 19) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    return v;
}

/// A finite, non-negative decimal; nullopt when malformed.
[[nodiscard]] inline auto parse_ratio(std::string_view s) -> std::optional<double> {
    if (s.empty() || s.size() > 32 ||
        s.find_first_not_of("0123456789.") != std::string_view::npos ||
        s.find('.') != s.rfind('.') || s.front() == '.' || s.back() == '.') {
        return std::nullopt;
    }
    return std::stod(std::string(s));
}

[[nodiscard]] inline auto parse_flag(std::string_view s) -> std::optional<bool> {
    if (s == "1" || s == "true" || s == "on" || s == "yes") {
        return true;
    }
    if (s.empty() || s == "0" || s == "false" || s == "off" || s == "no") {
        return false;
    }
    return std::nullopt;
}

/// `host:port`, with an IPv6 host in brackets; nullopt when malformed.
[[nodiscard]] inline auto parse_host_port(std::string_view v)
    -> std::optional<std::pair<std::string, std::uint16_t>> {
    const auto colon = v.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    const auto port = parse_u64(v.substr(colon + 1));
    if (!port || *port > 65535) {
        return std::nullopt;
    }
    std::string host(v.substr(0, colon));
    if (host.size() > 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    return std::pair{std::move(host), static_cast<std::uint16_t>(*port)};
}

[[nodiscard]] inline auto is_base_url(std::string_view v) -> bool {
    return (v.starts_with("http://") || v.starts_with("https://")) && !v.ends_with("/") &&
           v.find("://") + 3 < v.size();
}

[[nodiscard]] inline auto split_list(std::string_view v) -> std::vector<std::string> {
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

[[nodiscard]] inline auto is_account(std::string_view v) -> bool {
    return v.size() == 12 && v.find_first_not_of("0123456789") == std::string_view::npos;
}

/// `SNS_KMS*` into `o._kms`; the refusal, if any.
template<typename Get>
[[nodiscard]] auto parse_kms(const Get& get, sns_node_options& o) -> std::optional<std::string> {
    auto& k = o._kms;
    k._provider = get("SNS_KMS").value_or("off");
    k._passphrase_file = get("SNS_KMS_PASSPHRASE_FILE").value_or("");
    k._endpoint = get("SNS_KMS_ENDPOINT").value_or("");
    k._region = get("SNS_KMS_REGION").value_or(o._region);
    k._ca = get("SNS_KMS_CA").value_or("");
    k._access_key_id = get("SNS_KMS_ACCESS_KEY_ID").value_or("");
    k._secret_key_file = get("SNS_KMS_SECRET_KEY_FILE").value_or("");
    k._session_token_file = get("SNS_KMS_SESSION_TOKEN_FILE").value_or("");
    if (k._provider == "off") {
        return std::nullopt;
    }
    if (k._provider == "local") {
        if (k._passphrase_file.empty()) {
            return std::string(
                "SNS_KMS=local needs SNS_KMS_PASSPHRASE_FILE: every front end and delivery node "
                "derives the same keys from it");
        }
    } else if (k._provider == "aws" || k._provider == "kythira") {
        if (k._access_key_id.empty() || k._secret_key_file.empty()) {
            return "SNS_KMS=" + k._provider +
                   " needs SNS_KMS_ACCESS_KEY_ID and SNS_KMS_SECRET_KEY_FILE";
        }
        if (k._provider == "kythira" && k._endpoint.empty()) {
            return std::string("SNS_KMS=kythira needs SNS_KMS_ENDPOINT (host:port)");
        }
        if (!k._endpoint.empty() && !parse_host_port(k._endpoint)) {
            return std::string("SNS_KMS_ENDPOINT must be host:port");
        }
    } else {
        return "SNS_KMS must be off, local, aws or kythira, not '" + k._provider + "'";
    }
    if (!o.has(layers::role::front_end) && !o.has(layers::role::delivery)) {
        return std::string(
            "SNS_KMS is set on a node without front_end or delivery: only they seal and open "
            "messages");
    }
    return std::nullopt;
}

/// `SNS_TIER_*` into `o._tier`; the refusal, if any.
template<typename Get>
[[nodiscard]] auto parse_tier(const Get& get, sns_node_options& o) -> std::optional<std::string> {
    auto& t = o._tier;
    t._bucket = get("SNS_TIER_BUCKET").value_or("");
    t._endpoint = get("SNS_TIER_ENDPOINT").value_or("");
    t._region = get("SNS_TIER_REGION").value_or(o._region);
    t._ca = get("SNS_TIER_CA").value_or("");
    t._prefix = get("SNS_TIER_PREFIX").value_or("");
    t._access_key_id = get("SNS_TIER_ACCESS_KEY_ID").value_or("");
    t._secret_key_file = get("SNS_TIER_SECRET_KEY_FILE").value_or("");
    t._session_token_file = get("SNS_TIER_SESSION_TOKEN_FILE").value_or("");
    const auto hours = get("SNS_TIER_AFTER_HOURS");
    const auto ms = get("SNS_TIER_AFTER_MS");
    if (hours && ms) {
        return std::string("SNS_TIER_AFTER_HOURS and SNS_TIER_AFTER_MS are both set");
    }
    if (hours) {
        const auto n = parse_u64(*hours);
        if (!n || *n > 365 * 24) {
            return std::string("SNS_TIER_AFTER_HOURS must be a number of hours up to 8760");
        }
        t._after_ms = static_cast<std::int64_t>(*n) * 3600 * 1000;
    }
    for (const auto& [name, into] : {std::pair{"SNS_TIER_AFTER_MS", &t._after_ms},
                                     std::pair{"SNS_TIER_KEEP_FETCHED_MS", &t._keep_fetched_ms},
                                     std::pair{"SNS_TIER_INTERVAL_MS", &t._interval_ms}}) {
        if (const auto v = get(name)) {
            const auto n = parse_u64(*v);
            if (!n || *n > std::uint64_t{366} * 24 * 3600 * 1000) {
                return std::string(name) + " must be a number of milliseconds up to a year";
            }
            *into = static_cast<std::int64_t>(*n);
        }
    }
    if (t._interval_ms < 100) {
        return std::string("SNS_TIER_INTERVAL_MS must be at least 100");
    }
    if (!t.enabled()) {
        for (const auto* name : {"SNS_TIER_ENDPOINT", "SNS_TIER_PREFIX", "SNS_TIER_ACCESS_KEY_ID",
                                 "SNS_TIER_SECRET_KEY_FILE", "SNS_TIER_SESSION_TOKEN_FILE",
                                 "SNS_TIER_AFTER_HOURS", "SNS_TIER_AFTER_MS"}) {
            if (const auto v = get(name); v && !v->empty()) {
                return std::string(name) + " needs SNS_TIER_BUCKET";
            }
        }
        return std::nullopt;
    }
    if (!o.has(layers::role::data)) {
        return std::string(
            "SNS_TIER_BUCKET is set on a node without the data role: data nodes tier their "
            "publish logs and hold the object store's credentials");
    }
    if (t._access_key_id.empty() || t._secret_key_file.empty()) {
        return std::string(
            "SNS_TIER_BUCKET needs SNS_TIER_ACCESS_KEY_ID and SNS_TIER_SECRET_KEY_FILE");
    }
    if (!t._endpoint.empty() && !is_base_url(t._endpoint)) {
        return std::string(
            "SNS_TIER_ENDPOINT must be http(s)://host[:port] with no trailing slash");
    }
    return std::nullopt;
}

/// `KYTHIRA_SNS_CAPACITY_*` into `o._capacity`; the refusal, if any.
template<typename Get>
[[nodiscard]] auto parse_capacity(const Get& get, sns_node_options& o)
    -> std::optional<std::string> {
    auto& c = o._capacity;
    const auto layer = get("KYTHIRA_SNS_CAPACITY").value_or("");
    if (!layer.empty() && layer != "delivery") {
        return std::string("KYTHIRA_SNS_CAPACITY must be delivery or unset");
    }
    c._enabled = layer == "delivery";
    for (const auto& [name, into] : {std::pair{"KYTHIRA_SNS_CAPACITY_DRY_RUN", &c._dry_run},
                                     std::pair{"KYTHIRA_SNS_CAPACITY_SCALE_IN", &c._scale_in}}) {
        if (const auto v = get(name)) {
            const auto f = parse_flag(*v);
            if (!f) {
                return std::string(name) + " must be on or off";
            }
            *into = *f;
        }
    }
    for (const auto& [name, into] :
         {std::pair{"KYTHIRA_SNS_CAPACITY_MIN_MEMBERS", &c._min_members},
          std::pair{"KYTHIRA_SNS_CAPACITY_MAX_MEMBERS", &c._max_members}}) {
        if (const auto v = get(name)) {
            const auto n = parse_u64(*v);
            if (!n || *n > 10'000) {
                return std::string(name) + " must be a number up to 10000";
            }
            *into = static_cast<std::size_t>(*n);
        }
    }
    if (c._min_members < 1) {
        return std::string("KYTHIRA_SNS_CAPACITY_MIN_MEMBERS must be at least 1");
    }
    if (c._max_members != 0 && c._max_members < c._min_members) {
        return std::string(
            "KYTHIRA_SNS_CAPACITY_MAX_MEMBERS must be 0 or at least "
            "KYTHIRA_SNS_CAPACITY_MIN_MEMBERS");
    }
    for (const auto& [name, into] :
         {std::pair{"KYTHIRA_SNS_CAPACITY_BACKLOG_HIGH", &c._backlog_high},
          std::pair{"KYTHIRA_SNS_CAPACITY_BACKLOG_LOW", &c._backlog_low},
          std::pair{"KYTHIRA_SNS_CAPACITY_LATENCY_HIGH_MS", &c._latency_high_ms},
          std::pair{"KYTHIRA_SNS_CAPACITY_LATENCY_LOW_MS", &c._latency_low_ms},
          std::pair{"KYTHIRA_SNS_CAPACITY_OVERLOAD_CPU", &c._overload_cpu}}) {
        if (const auto v = get(name)) {
            const auto d = parse_ratio(*v);
            if (!d) {
                return std::string(name) + " must be a non-negative number";
            }
            *into = *d;
        }
    }
    if (c._overload_cpu > 1.0) {
        return std::string("KYTHIRA_SNS_CAPACITY_OVERLOAD_CPU must be from 0 to 1");
    }
    for (const auto& [name, into] :
         {std::pair{"KYTHIRA_SNS_CAPACITY_SUSTAINED_MS", &c._sustained},
          std::pair{"KYTHIRA_SNS_CAPACITY_SCALE_IN_SUSTAINED_MS", &c._scale_in_sustained},
          std::pair{"KYTHIRA_SNS_CAPACITY_COOLDOWN_MS", &c._cooldown},
          std::pair{"KYTHIRA_SNS_CAPACITY_DRAIN_DEADLINE_MS", &c._drain_deadline},
          std::pair{"KYTHIRA_SNS_CAPACITY_INTERVAL_MS", &c._interval}}) {
        if (const auto v = get(name)) {
            const auto n = parse_u64(*v);
            if (!n || *n < 100 || *n > 86'400'000) {
                return std::string(name) + " must be from 100 to 86400000";
            }
            *into = std::chrono::milliseconds(*n);
        }
    }
    c._docker_url = get("KYTHIRA_SNS_CAPACITY_DOCKER_URL").value_or(c._docker_url);
    c._docker_image = get("KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE").value_or("");
    c._docker_network = get("KYTHIRA_SNS_CAPACITY_DOCKER_NETWORK").value_or("");
    c._docker_cluster = get("KYTHIRA_SNS_CAPACITY_DOCKER_CLUSTER").value_or("");
    if (const auto v = get("KYTHIRA_SNS_CAPACITY_NODE_PORT")) {
        const auto n = parse_u64(*v);
        if (!n || *n > 65535) {
            return std::string("KYTHIRA_SNS_CAPACITY_NODE_PORT must be a port");
        }
        c._node_port = static_cast<std::uint16_t>(*n);
    }
    // `;`-separated, since a value (an endpoint list) holds commas.
    const auto env = get("KYTHIRA_SNS_CAPACITY_JOIN_ENV").value_or("");
    for (std::size_t start = 0; start < env.size();) {
        const auto semi = std::min(env.find(';', start), env.size());
        const auto item = env.substr(start, semi - start);
        if (!item.empty()) {
            if (item.find('=') == std::string::npos || item.starts_with("KYTHIRA_NODE_ID=")) {
                return std::string(
                    "KYTHIRA_SNS_CAPACITY_JOIN_ENV entries are KEY=VALUE, and KYTHIRA_NODE_ID is "
                    "the provider's to set");
            }
            c._join_env.push_back(item);
        }
        start = semi + 1;
    }
    if (!c._enabled) {
        return std::nullopt;
    }
    if (!o.has(layers::role::data)) {
        return std::string(
            "KYTHIRA_SNS_CAPACITY needs the data role: the topic group's leader runs the loop, "
            "on the member list it holds");
    }
    // The Docker quorum manager needs all three even in a dry run, where
    // it still lists the machines it would manage.
    for (const auto& [name, value] :
         {std::pair{"KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE", &c._docker_image},
          std::pair{"KYTHIRA_SNS_CAPACITY_DOCKER_NETWORK", &c._docker_network},
          std::pair{"KYTHIRA_SNS_CAPACITY_DOCKER_CLUSTER", &c._docker_cluster}}) {
        if (value->empty()) {
            return std::string(name) +
                   " is required with KYTHIRA_SNS_CAPACITY: the image new delivery nodes run, "
                   "the network they join and the cluster label they carry";
        }
    }
    if (c._backlog_high <= 0.0 && c._latency_high_ms <= 0.0 && c._overload_cpu <= 0.0) {
        return std::string(
            "KYTHIRA_SNS_CAPACITY: set at least one of KYTHIRA_SNS_CAPACITY_BACKLOG_HIGH, "
            "_LATENCY_HIGH_MS and _OVERLOAD_CPU above 0");
    }
    if ((c._backlog_high > 0.0 && c._backlog_low >= c._backlog_high) ||
        (c._latency_high_ms > 0.0 && c._latency_low_ms >= c._latency_high_ms)) {
        return std::string("KYTHIRA_SNS_CAPACITY: each low mark must be below its high mark");
    }
    if (c._scale_in_sustained < c._sustained) {
        return std::string(
            "KYTHIRA_SNS_CAPACITY_SCALE_IN_SUSTAINED_MS must be at least "
            "KYTHIRA_SNS_CAPACITY_SUSTAINED_MS");
    }
    return std::nullopt;
}

}  // namespace node_options_detail

/// The options, or the refusal to print.
[[nodiscard]] inline auto sns_node_options_from_env(const sns_env& env)
    -> std::variant<sns_node_options, std::string> {
    using namespace node_options_detail;
    sns_node_options o;
    const auto get = [&](std::string_view name) { return env(name); };
    const auto get_or = [&](std::string_view name, const std::string& fallback) {
        return get(name).value_or(fallback);
    };
    if (const auto v = get("SNS_LISTEN")) {
        const auto hp = parse_host_port(*v);
        if (!hp) {
            return std::string("SNS_LISTEN must be host:port, got '" + *v + "'");
        }
        o._listen_host = hp->first;
        o._listen_port = hp->second;
    }
    if (const auto v = get("SNS_ALLOW_PLAINTEXT")) {
        const auto f = parse_flag(*v);
        if (!f) {
            return std::string("SNS_ALLOW_PLAINTEXT must be on or off");
        }
        o._allow_plaintext = *f;
    }
    o._tls_cert_path = get_or("SNS_TLS_CERT", "");
    o._tls_key_path = get_or("SNS_TLS_KEY", "");
    if (!o._allow_plaintext && (o._tls_cert_path.empty() || o._tls_key_path.empty())) {
        return std::string(
            "SNS_TLS_CERT and SNS_TLS_KEY are required unless SNS_ALLOW_PLAINTEXT=on");
    }
    o._endpoint = get_or("SNS_ENDPOINT", "");
    if (!o._endpoint.empty() && !is_base_url(o._endpoint)) {
        return std::string("SNS_ENDPOINT must be http(s)://host[:port] with no trailing slash");
    }
    o._region = get_or("SNS_REGION", o._region);
    o._partition = get_or("SNS_PARTITION", o._partition);
    if (o._region.empty() || o._partition.empty()) {
        return std::string("SNS_REGION and SNS_PARTITION must not be empty");
    }
    o._static_keys_file = get_or("SNS_STATIC_KEYS_FILE", "");
    if (o._static_keys_file.empty()) {
        return std::string("SNS_STATIC_KEYS_FILE is required");
    }
    o._signing_key_file = get_or("SNS_SIGNING_KEY_FILE", "");
    o._signing_cert_file = get_or("SNS_SIGNING_CERT_FILE", "");
    if (o._signing_key_file.empty() != o._signing_cert_file.empty()) {
        return std::string("SNS_SIGNING_KEY_FILE and SNS_SIGNING_CERT_FILE go together");
    }
    if (const auto v = get("SNS_SIGNING_KEY_ROTATE_DAYS")) {
        // The topic state keeps the newest keys only: a week apart, the
        // ones it keeps cover the keyring's 24-day overlap.
        const auto n = parse_u64(*v);
        if (!n || (*n != 0 && (*n < 7 || *n > 3650))) {
            return std::string("SNS_SIGNING_KEY_ROTATE_DAYS must be 0 or from 7 to 3650");
        }
        if (*n != 0 && !o._signing_key_file.empty()) {
            return std::string(
                "SNS_SIGNING_KEY_ROTATE_DAYS rotates the shared key; it does not go with "
                "SNS_SIGNING_KEY_FILE");
        }
        o._signing_key_rotate_days = *n;
    }
    o._http_ca = get_or("SNS_HTTP_CA", "");
    if (const auto v = get("SNS_TOPIC_GROUPS")) {
        const auto n = parse_u64(*v);
        if (!n || *n == 0 || *n > 64) {
            return std::string("SNS_TOPIC_GROUPS must be from 1 to 64");
        }
        o._topic_groups = static_cast<std::uint32_t>(*n);
    }
    if (const auto v = get("SNS_GROUP_REPLICAS")) {
        const auto n = parse_u64(*v);
        if (!n || *n > 64) {
            return std::string("SNS_GROUP_REPLICAS must be from 0 to 64");
        }
        o._group_replicas = static_cast<std::uint32_t>(*n);
    }

    o._sqs_endpoint = get_or("SNS_SQS_ENDPOINT", "");
    if (!o._sqs_endpoint.empty() && !is_base_url(o._sqs_endpoint)) {
        return std::string("SNS_SQS_ENDPOINT must be http(s)://host[:port] with no trailing slash");
    }
    o._sqs_access_key_id = get_or("SNS_SQS_ACCESS_KEY_ID", "");
    o._sqs_secret_key_file = get_or("SNS_SQS_SECRET_KEY_FILE", "");
    o._sqs_ca = get_or("SNS_SQS_CA", "");
    if (!o._sqs_endpoint.empty() &&
        (o._sqs_access_key_id.empty() || o._sqs_secret_key_file.empty())) {
        return std::string(
            "SNS_SQS_ENDPOINT needs SNS_SQS_ACCESS_KEY_ID and SNS_SQS_SECRET_KEY_FILE");
    }

    if (const auto v = get("SNS_AWS_SQS_ACCOUNTS")) {
        o._aws_sqs_accounts = split_list(*v);
        for (const auto& a : o._aws_sqs_accounts) {
            if (!is_account(a)) {
                return std::string("SNS_AWS_SQS_ACCOUNTS items must be 12-digit accounts, got '" +
                                   a + "'");
            }
        }
    }
    o._aws_access_key_id = get_or("SNS_AWS_ACCESS_KEY_ID", "");
    o._aws_secret_key_file = get_or("SNS_AWS_SECRET_KEY_FILE", "");
    o._aws_session_token_file = get_or("SNS_AWS_SESSION_TOKEN_FILE", "");
    if (!o._aws_sqs_accounts.empty() &&
        (o._aws_access_key_id.empty() || o._aws_secret_key_file.empty())) {
        return std::string(
            "SNS_AWS_SQS_ACCOUNTS needs SNS_AWS_ACCESS_KEY_ID and SNS_AWS_SECRET_KEY_FILE");
    }

    o._smtp_relay = get_or("SNS_SMTP_RELAY", "");
    if (!o._smtp_relay.empty() && !parse_host_port(o._smtp_relay)) {
        return std::string("SNS_SMTP_RELAY must be host:port");
    }
    o._smtp_tls = get_or("SNS_SMTP_TLS", o._smtp_tls);
    if (o._smtp_tls != "starttls" && o._smtp_tls != "implicit" && o._smtp_tls != "none") {
        return std::string("SNS_SMTP_TLS must be starttls, implicit or none");
    }
    o._smtp_username = get_or("SNS_SMTP_USERNAME", "");
    o._smtp_password_file = get_or("SNS_SMTP_PASSWORD_FILE", "");
    if (o._smtp_username.empty() != o._smtp_password_file.empty()) {
        return std::string("SNS_SMTP_USERNAME and SNS_SMTP_PASSWORD_FILE go together");
    }
    o._smtp_from = get_or("SNS_SMTP_FROM", o._smtp_from);
    if (o._smtp_from.find('@') == std::string::npos) {
        return std::string("SNS_SMTP_FROM must be an email address");
    }

    if (const auto v = get("SNS_COMPAT"); v && !v->empty()) {
        for (const auto& item : split_list(*v)) {
            const auto eq = item.find('=');
            if (eq == std::string::npos || eq == 0) {
                return std::string("SNS_COMPAT items must be name=value");
            }
            o._compat.emplace_back(item.substr(0, eq), item.substr(eq + 1));
        }
    }
    if (const auto v = get("SNS_MAX_BODY_BYTES")) {
        const auto n = parse_u64(*v);
        if (!n || *n < 1024) {
            return std::string("SNS_MAX_BODY_BYTES must be a number of at least 1024");
        }
        o._max_body_bytes = *n;
    }
    if (const auto v = get("SNS_DELIVERY_IDLE_MS")) {
        const auto n = parse_u64(*v);
        if (!n || *n < 10 || *n > 60'000) {
            return std::string("SNS_DELIVERY_IDLE_MS must be from 10 to 60000");
        }
        o._delivery_idle_ms = *n;
    }
    if (const auto v = get("SNS_MEMBERSHIP_INTERVAL_MS")) {
        const auto n = parse_u64(*v);
        if (!n || *n < 100 || *n > 600'000) {
            return std::string("SNS_MEMBERSHIP_INTERVAL_MS must be from 100 to 600000");
        }
        o._membership_interval_ms = *n;
    }
    o._placement_group = get_or("SNS_PLACEMENT_GROUP", "");
    o._forward_secret = get_or("SNS_FORWARD_SECRET", "");
    if (!o._forward_secret.empty() && o._forward_secret.size() < 16) {
        return std::string("SNS_FORWARD_SECRET must be at least 16 bytes");
    }
    if (const auto v = get("KYTHIRA_SNS_ROLES")) {
        try {
            o._roles = layers::role_set::parse(
                *v,
                layers::role_set{layers::role::gateway, layers::role::front_end, layers::role::data,
                                 layers::role::segments, layers::role::delivery});
        } catch (const std::invalid_argument& e) {
            return std::string("KYTHIRA_SNS_ROLES: ") + e.what();
        }
        if (o._roles.empty()) {
            return std::string(
                "KYTHIRA_SNS_ROLES must name at least one of gateway, front_end, "
                "data, segments, delivery");
        }
    }
    for (const auto* name :
         {"SNS_DATA_ENDPOINTS", "SNS_FRONT_END_ENDPOINTS", "SNS_DELIVERY_ENDPOINTS"}) {
        const std::string_view n(name);
        auto& into = n == "SNS_DATA_ENDPOINTS"        ? o._data_endpoints
                     : n == "SNS_FRONT_END_ENDPOINTS" ? o._front_end_endpoints
                                                      : o._delivery_endpoints;
        for (const auto& url : split_list(get_or(name, ""))) {
            if (!is_base_url(url)) {
                return std::string(name) +
                       " items must be scheme://host:port with no trailing slash";
            }
            into.push_back(url);
        }
    }
    try {
        o._segment_nodes = parse_segment_nodes(get_or("SNS_SEGMENT_NODES", ""));
    } catch (const std::invalid_argument& e) {
        return std::string("SNS_SEGMENT_NODES: ") + e.what();
    }
    if (o.has(layers::role::data) && !o.has(layers::role::segments) && o._segment_nodes.empty()) {
        return std::string(
            "SNS_SEGMENT_NODES is required by a data node without the segments role: its "
            "publish log is a volume on one of them");
    }
    if (o.has(layers::role::segments) && !o.has(layers::role::data) && o._segment_nodes.empty()) {
        return std::string(
            "SNS_SEGMENT_NODES is required by a segment node apart: it must be listed there to "
            "hold data nodes' volumes");
    }
    if (!o._segment_nodes.empty() && o._forward_secret.empty() &&
        (o.has(layers::role::segments) || o.has(layers::role::data))) {
        return std::string(
            "SNS_FORWARD_SECRET is required with SNS_SEGMENT_NODES: data nodes sign their "
            "volume calls with it");
    }
    if ((o.has(layers::role::front_end) || o.has(layers::role::delivery)) &&
        !o.has(layers::role::data) && o._data_endpoints.empty()) {
        return std::string(
            "SNS_DATA_ENDPOINTS is required by a front end or delivery node without the data "
            "role");
    }
    if (o.has(layers::role::front_end) && !o.has(layers::role::delivery) &&
        o._delivery_endpoints.empty()) {
        return std::string(
            "SNS_DELIVERY_ENDPOINTS is required by a front end without the delivery role: it "
            "hands Subscribe's confirmations to a delivery node");
    }
    if (!o.has(layers::role::delivery)) {
        // Requirement 10.5: the credentials for real SQS, Kythira SQS and
        // SMTP live on delivery nodes alone.
        for (const auto* name :
             {"SNS_SQS_ENDPOINT", "SNS_SQS_ACCESS_KEY_ID", "SNS_SQS_SECRET_KEY_FILE",
              "SNS_AWS_SQS_ACCOUNTS", "SNS_AWS_ACCESS_KEY_ID", "SNS_AWS_SECRET_KEY_FILE",
              "SNS_AWS_SESSION_TOKEN_FILE", "SNS_SMTP_RELAY", "SNS_SMTP_USERNAME",
              "SNS_SMTP_PASSWORD_FILE"}) {
            if (const auto v = get(name); v && !v->empty()) {
                return std::string(name) +
                       " is set on a node without the delivery role: delivery credentials "
                       "belong on delivery nodes alone";
            }
        }
    }
    if (o.has(layers::role::gateway) && !o.has(layers::role::front_end) &&
        o._front_end_endpoints.empty()) {
        return std::string(
            "SNS_FRONT_END_ENDPOINTS is required by a gateway without the front_end role");
    }
    if (!o.has(layers::role::data) && o._forward_secret.empty()) {
        return std::string(
            "SNS_FORWARD_SECRET is required without the data role: every call to the data "
            "layer is signed with it");
    }
    if (o.has(layers::role::gateway) != o.has(layers::role::front_end) &&
        o._forward_secret.empty()) {
        return std::string(
            "SNS_FORWARD_SECRET is required when gateways and front ends run apart: a gateway's "
            "calls to a front end are signed with it");
    }
    if (o.has(layers::role::front_end) != o.has(layers::role::delivery) &&
        o._forward_secret.empty()) {
        return std::string(
            "SNS_FORWARD_SECRET is required when front ends and delivery nodes run apart: "
            "confirmations are handed over signed with it");
    }
    if (auto refused = parse_capacity(get, o)) {
        return std::move(*refused);
    }
    if (auto refused = parse_kms(get, o)) {
        return std::move(*refused);
    }
    if (auto refused = parse_tier(get, o)) {
        return std::move(*refused);
    }
    o._identity_cluster = get_or("SNS_IDENTITY_CLUSTER", o._identity_cluster);
    if (o._identity_cluster.empty() || o._identity_cluster.size() > 128 ||
        o._identity_cluster.find_first_not_of("abcdefghijklmnopqrstuvwxyz"
                                              "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~") !=
            std::string::npos) {
        return std::string(
            "SNS_IDENTITY_CLUSTER must be 1-128 letters, digits, '-', '.', '_' or '~'");
    }
    return o;
}

}  // namespace kythira::sns
