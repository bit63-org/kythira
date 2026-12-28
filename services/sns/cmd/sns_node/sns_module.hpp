// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// SNS as a service module, number 10 (.kiro/specs/sns-compatible-
// notifications/ task 9): the topic state machine on a multi_raft host over
// the node's Raft transport, its publish log in the node's record segment
// store, delivery workers under leases, and the SNS API on its own listener.
// A publish is answered once its entry has committed in the group.
//
// Data directory (the node's sns/ in kythira_node; the node's own
// directory in sns_node):
//   raft/<group>/   each group's Raft log
//   segments/       the record segment store (publish logs)
//   snapshots/      incoming snapshot transfers
//
// The module bootstraps SNS_TOPIC_GROUPS groups (one by default), each over
// its own tile of the key space with every data voter as a voter. A topic
// lives in the group its account and name hash to (sns_topic_groups.hpp);
// group 0 also holds the delivery member list and the signing keys. The
// count is kept in data_dir/topic-groups and fixed once formed: another
// count would route topics to groups that do not hold them, so a node
// started with one refuses to start. SNS_GROUP_REPLICAS places each
// group on that many founding voters in turn; a data node reaches a group
// it serves no replica of through the other data nodes, as a front end
// apart reaches every group. Any node answers any request: a node
// that does not lead sends the command to the leader's SNS listener
// (sns_forward.hpp), signed with SNS_FORWARD_SECRET, and waits for its own
// replica to apply it before answering. A replica restoring a snapshot
// fetches the publish log segments it lacks from its peers the same way.
//
// Layers (KYTHIRA_SNS_ROLES, gateway,front_end,data,delivery by default): a
// node with `data` holds the replica and answers other layers' commits and
// named reads (sns_data_access.hpp); a node with front_end or delivery but
// no `data` reaches the topic state through remote_topic_store over
// SNS_DATA_ENDPOINTS (sns_remote_store.hpp); a node with gateway but no
// front_end checks each client's signature and hands the request to a
// front end over SNS_FRONT_END_ENDPOINTS (sns_gateway.hpp); a node without
// `gateway` serves no clients, and a front end serves gateways' calls.
// Internal callers are held to their layer identities over TLS
// (sns_layers.hpp).
//
// Every delivery node runs a delivery worker, owner named by its node id,
// over its own replica when it has the data role and over the data layer
// otherwise: the leases in the topic state give each delivery partition one
// worker at a time, a worker's lease and cursor commits go to the leader
// like any command, and a stopped node's partitions move to another once
// its leases lapse (or at once, on a clean stop, which releases them).
// Only delivery nodes read the delivery credentials (real SQS, Kythira SQS,
// SMTP; Requirement 10.5), so a front end without the delivery role hands
// Subscribe's confirmations to one over SNS_DELIVERY_ENDPOINTS
// (sns_confirm_handoff.hpp).
//
// Settings: the SNS_* settings of sns_node_options.hpp, with the listener's
// certificate, key and plaintext switch taken from the node's
// KYTHIRA_NODE_TLS_* and KYTHIRA_NODE_INSECURE_PLAINTEXT when unset, and
//   SNS_PEER_ENDPOINTS  id=scheme://host:port of every node's SNS listener;
//                       by default each Raft peer's host on this node's SNS
//                       port
//   SNS_PEER_CA         the CA a peer call checks the callee against
//                       [KYTHIRA_NODE_TLS_CA]
//   SNS_PROPOSE_TIMEOUT_MS  how long a proposal waits to commit [5000]
//   SNS_DATA_VOTERS     the ids, comma-separated, of the data nodes that
//                       form the topic group; any other data node in
//                       KYTHIRA_NODE_PEERS joins only when an evacuation
//                       adds it (sns_membership.hpp) [every peer]
// and the Raft tuning module_tuning() maps under SNS_ in kythira_node
// (the bare KYTHIRA_* names in sns_node). More than one node needs
// SNS_FORWARD_SECRET, and SNS_SIGNING_KEY_FILE so that every node signs
// with the key whose certificate any of them serves.

#include "sns_delivery_capacity_factory.hpp"

#include <kythira/sns/sns_actions.hpp>
#include <kythira/sns/sns_compat_profile.hpp>
#include <kythira/sns/sns_confirm_handoff.hpp>
#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_delivery_membership.hpp>
#include <kythira/sns/sns_forward.hpp>
#include <kythira/sns/sns_kms.hpp>
#include <kythira/sns/sns_front_end.hpp>
#include <kythira/sns/sns_links.hpp>
#include <kythira/sns/sns_listener.hpp>
#include <kythira/sns/sns_local_node.hpp>
#include <kythira/sns/sns_membership.hpp>
#include <kythira/sns/sns_node_options.hpp>
#include <kythira/sns/sns_data_access.hpp>
#include <kythira/sns/sns_layers.hpp>
#include <kythira/sns/sns_raft_store.hpp>
#include <kythira/sns/sns_remote_store.hpp>
#include <kythira/sns/sns_topic_groups.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_signing.hpp>
#include <kythira/sns/sns_signing_share.hpp>
#include <kythira/sns/sns_tiering.hpp>
#include <kythira/sns/sns_targets.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>
#include <kythira/sns/sns_transports.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/binary_file_persistence.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/host_node_id.hpp>
#include <raft/json_serializer.hpp>
#include <raft/metrics.hpp>
#include <raft/module_registry.hpp>
#include <raft/mtls_https_client.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/node_core.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/remote_segment_store.hpp>
#include <raft/replica_evacuation.hpp>
#include <raft/replica_migration_wire.hpp>
#include <raft/segment_store_move.hpp>
#include <raft/segment_volume_placement.hpp>
#include <raft/segment_volume_service.hpp>
#include <raft/service_module.hpp>
#include <raft/static_key_authorizer.hpp>
#include <raft/static_keys_file.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <mutex>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::sns_node {

/// The module's settings beyond the listener's.
struct cluster_options {
    std::filesystem::path _data_dir;
    /// Every node's SNS listener, this one included; empty for one node.
    std::map<kythira::host_node_id, std::string> _peer_endpoints;
    /// Every data node KYTHIRA_NODE_PEERS names: the group's members and
    /// the nodes an evacuation may add.
    std::vector<kythira::host_node_id> _voters;
    /// The ones that form the group (SNS_DATA_VOTERS; every peer by
    /// default).
    std::vector<kythira::host_node_id> _founding;
    /// This node's id, from KYTHIRA_NODE_ID.
    kythira::host_node_id _self{};
    std::string _peer_ca;
    std::chrono::milliseconds _propose_timeout{5000};
    std::chrono::milliseconds _tick_interval{5};
    std::chrono::milliseconds _election_timeout_min{300};
    std::chrono::milliseconds _election_timeout_max{600};
    std::chrono::milliseconds _heartbeat_interval{75};
    std::chrono::milliseconds _rpc_timeout{2000};
    kythira::log_level _log_level{kythira::log_level::info};
};

namespace module_detail {

/// `env`, with the listener's TLS files and plaintext switch falling back
/// to the node's.
[[nodiscard]] inline auto with_node_defaults(service_node::env_lookup env)
    -> service_node::env_lookup {
    return [env = std::move(env)](std::string_view name) -> std::optional<std::string> {
        if (auto v = env(name)) {
            return v;
        }
        if (name == "SNS_TLS_CERT") {
            return env("KYTHIRA_NODE_TLS_CERT");
        }
        if (name == "SNS_TLS_KEY") {
            return env("KYTHIRA_NODE_TLS_KEY");
        }
        if (name == "SNS_PEER_CA") {
            return env("KYTHIRA_NODE_TLS_CA");
        }
        if (name == "SNS_ALLOW_PLAINTEXT") {
            return env("KYTHIRA_NODE_INSECURE_PLAINTEXT");
        }
        return std::nullopt;
    };
}

[[nodiscard]] inline auto millis(const service_node::env_lookup& env, std::string_view name,
                                 std::chrono::milliseconds fallback) -> std::chrono::milliseconds {
    const auto v = env(name);
    if (!v) {
        return fallback;
    }
    const auto n = sns::node_options_detail::parse_u64(*v);
    if (!n || *n == 0 || *n > 3'600'000) {
        throw std::invalid_argument(std::string(name) +
                                    " must be 1 to 3600000 milliseconds, got '" + *v + "'");
    }
    return std::chrono::milliseconds(*n);
}

[[nodiscard]] inline auto peer_id(std::string_view what, std::string_view text)
    -> kythira::host_node_id {
    auto id = kythira::parse_host_peer_node_id(text);
    if (!id) {
        throw std::invalid_argument(std::string(what) + ": node id '" + std::string(text) +
                                    "': " + id.error());
    }
    return std::move(id).value();
}

/// `id=url,...`
[[nodiscard]] inline auto parse_endpoints(std::string_view text)
    -> std::map<kythira::host_node_id, std::string> {
    std::map<kythira::host_node_id, std::string> out;
    for (const auto& item : service_node::split_services(std::string(text))) {
        const auto eq = item.find('=');
        if (eq == std::string::npos || eq == 0 || eq + 1 == item.size()) {
            throw std::invalid_argument(
                "SNS_PEER_ENDPOINTS: expected id=scheme://host:port, got '" + item + "'");
        }
        const auto url = item.substr(eq + 1);
        if (!url.starts_with("http://") && !url.starts_with("https://")) {
            throw std::invalid_argument("SNS_PEER_ENDPOINTS: '" + url + "' is not an http(s) URL");
        }
        out[peer_id("SNS_PEER_ENDPOINTS", item.substr(0, eq))] = url;
    }
    return out;
}

[[nodiscard]] inline auto read_file(const std::string& path, std::string_view what) -> std::string {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::invalid_argument("cannot read " + std::string(what) + " " + path);
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

/// A secret file's contents less trailing white space; refused when empty.
[[nodiscard]] inline auto read_secret(const std::string& path, std::string_view what)
    -> std::string {
    auto v = read_file(path, what);
    while (!v.empty() && (v.back() == '\n' || v.back() == '\r' || v.back() == ' ')) {
        v.pop_back();
    }
    if (v.empty()) {
        throw std::invalid_argument(std::string(what) + " " + path + " is empty");
    }
    return v;
}

[[nodiscard]] inline auto parse_log_level(std::string_view s) -> kythira::log_level {
    if (s == "trace") {
        return kythira::log_level::trace;
    }
    if (s == "debug") {
        return kythira::log_level::debug;
    }
    if (s == "warning" || s == "warn") {
        return kythira::log_level::warning;
    }
    if (s == "error") {
        return kythira::log_level::error;
    }
    return kythira::log_level::info;
}

/// The delivery targets the settings name: HTTP always, Kythira SQS
/// through its API, real SQS for the listed accounts, SMTP when a relay is
/// given.
[[nodiscard]] inline auto targets_from(const sns::sns_node_options& o) -> sns::delivery_targets {
    sns::network_targets_config c;
    c._http._ca_path = o._http_ca;
    if (!o._sqs_endpoint.empty()) {
        sns::sqs_api_config q;
        q._endpoint = o._sqs_endpoint;
        q._access_key_id = o._sqs_access_key_id;
        q._secret_access_key = read_secret(o._sqs_secret_key_file, "SNS_SQS_SECRET_KEY_FILE");
        q._ca_path = o._sqs_ca;
        c._kythira_sqs_api = std::move(q);
    }
    if (!o._aws_sqs_accounts.empty()) {
        sns::sqs_api_config q;
        q._access_key_id = o._aws_access_key_id;
        q._secret_access_key = read_secret(o._aws_secret_key_file, "SNS_AWS_SECRET_KEY_FILE");
        if (!o._aws_session_token_file.empty()) {
            q._session_token = read_secret(o._aws_session_token_file, "SNS_AWS_SESSION_TOKEN_FILE");
        }
        c._aws_sqs = std::move(q);
        c._aws_sqs_accounts = o._aws_sqs_accounts;
    }
    if (!o._smtp_relay.empty()) {
        sns::smtp_config m;
        m._relay = o._smtp_relay;
        m._tls = o._smtp_tls == "implicit" ? sns::smtp_tls::implicit
                 : o._smtp_tls == "none"   ? sns::smtp_tls::none
                                           : sns::smtp_tls::starttls;
        m._username = o._smtp_username;
        if (!o._smtp_password_file.empty()) {
            m._password = read_secret(o._smtp_password_file, "SNS_SMTP_PASSWORD_FILE");
        }
        m._from = o._smtp_from;
        c._smtp = std::move(m);
    }
    return sns::network_targets(c);
}

/// The archive tier `SNS_TIER_*` names: an S3-compatible store over
/// SigV4, with the secrets read from their files now.
[[nodiscard]] inline auto tier_from(const sns::sns_tier_options& t) -> sns::tier_store {
    sns::s3_tier_config c;
    c._endpoint = t._endpoint;
    c._region = t._region;
    c._bucket = t._bucket;
    c._ca_path = t._ca;
    c._access_key_id = t._access_key_id;
    c._secret_access_key = read_secret(t._secret_key_file, "SNS_TIER_SECRET_KEY_FILE");
    if (!t._session_token_file.empty()) {
        c._session_token = read_secret(t._session_token_file, "SNS_TIER_SESSION_TOKEN_FILE");
    }
    return sns::make_tier_store(std::make_shared<const sns::s3_tier_client>(std::move(c)),
                                t._prefix);
}

}  // namespace module_detail

/// SNS's multi_raft types on a node whose transport is `Host`'s.
template<typename Host> struct module_host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = kythira::host_node_id;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    /// Not used by the host: the wire is the node's transport's.
    using serializer_type = kythira::json_rpc_serializer<std::vector<std::byte>>;

    using network_client_type =
        kythira::transport_client_handle<typename Host::client_type, node_id_type>;
    using network_server_type = typename Host::view_type;

    using persistence_engine_type =
        kythira::binary_file_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = sns::topic_state_machine<log_index_type>;

    using configuration_type = kythira::raft_configuration;

    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                                        group_id_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type,
                                          group_id_type>;
    using install_snapshot_response_type =
        kythira::install_snapshot_response<term_id_type, group_id_type>;
};

template<typename Host> class sns_module final : public service_node::service_module<Host> {
public:
    using types = module_host_types<Host>;
    using raft_host = kythira::multi_raft<types, std::string, std::uint64_t>;
    using raft_config = kythira::multi_raft_config<types, std::string, std::uint64_t>;
    using store_type = sns::raft_topic_store<raft_host>;
    using authorizer_type = aws_auth::static_key_authorizer;
    using front_end_type = sns::front_end<authorizer_type>;
    using handler_type = sns::sns_http_handler<front_end_type>;

    /// The local id of the bootstrap group.
    static constexpr std::uint64_t k_first_group = 1;
    /// A store record's segment node and volume for this node's own disk.
    static constexpr std::string_view k_local_store = "local";

    /// @param standalone sns_node's module: the data directory is the
    ///        node's own and the Raft tuning is read under its bare names.
    explicit sns_module(bool standalone = false) : _standalone(standalone) {}
    sns_module(const sns_module&) = delete;
    auto operator=(const sns_module&) -> sns_module& = delete;
    sns_module(sns_module&&) = delete;
    auto operator=(sns_module&&) -> sns_module& = delete;
    ~sns_module() override { stop(); }

    [[nodiscard]] auto name() const -> std::string_view override { return "sns"; }
    [[nodiscard]] auto number() const -> std::uint8_t override {
        return service_node::module_numbers::sns;
    }
    [[nodiscard]] auto env_prefix() const -> std::string_view override { return "SNS_"; }
    [[nodiscard]] auto data_subdir() const -> std::string override {
        return _standalone ? std::string() : std::string("sns");
    }

    /// Everything that can be wrong with the configuration fails here,
    /// before a port is bound.
    [[nodiscard]] auto configure(const service_node::env_lookup& raw)
        -> std::optional<std::string> override {
        try {
            const auto env = module_detail::with_node_defaults(
                _standalone ? raw : service_node::module_tuning(raw, "SNS_"));
            auto parsed = sns::sns_node_options_from_env(env);
            if (const auto* refused = std::get_if<std::string>(&parsed)) {
                return *refused;
            }
            _opt = std::get<sns::sns_node_options>(std::move(parsed));
            _groups = sns::topic_groups{_opt._topic_groups};
            auto node = service_node::node_config_from_env(raw);
            if (const auto* refused = std::get_if<std::string>(&node)) {
                return *refused;
            }
            read_cluster_options(env, std::get<service_node::node_config>(node));
            if (auto refused = settle_replica()) {
                return refused;
            }
            if (_opt.has(layers::role::data) && !_opt.has(layers::role::segments)) {
                // Every founding voter's volume on its own segment node,
                // settled now rather than at start (volume_assignments).
                try {
                    static_cast<void>(volume_assignments());
                } catch (const std::invalid_argument& e) {
                    return std::string("SNS_SEGMENT_NODES: ") + e.what();
                }
            }
            if (_cluster_opt._voters.size() > 1 && _opt._forward_secret.empty()) {
                return std::string(
                    "SNS_FORWARD_SECRET is required with more than one node: followers forward "
                    "commands to the leader and fetch segments signed with it");
            }
            // A front end serves the certificate that delivery signs with:
            // apart, or on more than one node, they must share the key, from
            // a file or sealed in the topic state under the forward secret.
            const bool signs_or_serves =
                _opt.has(layers::role::front_end) || _opt.has(layers::role::delivery);
            const bool all_here = _opt.has(layers::role::front_end) &&
                                  _opt.has(layers::role::delivery) && _opt.has(layers::role::data);
            if ((_cluster_opt._voters.size() > 1 || (signs_or_serves && !all_here)) &&
                _opt._signing_key_file.empty() && _opt._forward_secret.empty()) {
                return std::string(
                    "SNS_SIGNING_KEY_FILE and SNS_SIGNING_CERT_FILE, or SNS_FORWARD_SECRET to "
                    "share a key through the topic state, are required with more than one node: "
                    "every node must sign with the key whose certificate any of them serves");
            }
            if (_opt._signing_key_rotate_days != 0 && _opt._forward_secret.empty()) {
                return std::string(
                    "SNS_SIGNING_KEY_ROTATE_DAYS rotates the key shared under "
                    "SNS_FORWARD_SECRET, which is not set");
            }
            if (_opt._capacity._enabled) {
                const layers::layer_capacity_policy<> policy{
                    sns::capacity_detail::policy_config(_opt._capacity)};
                if (const auto errors = policy.get_validation_errors(); !errors.empty()) {
                    return "KYTHIRA_SNS_CAPACITY: " + errors.front();
                }
            }
            std::string bad;
            const auto profile = sns::cluster_profile(_opt._compat, &bad);
            if (!profile) {
                return "SNS_COMPAT refused: " + bad;
            }
            _service_config._profile = *profile;
            if (_opt.has(layers::role::delivery)) {
                // Requirement 10.5: no other layer reads the credentials.
                _targets = module_detail::targets_from(_opt);
            }
            if (_opt._tier.enabled()) {
                // A FIFO topic's archive in object storage (task 8): data
                // nodes only, with their own credentials.
                _tier = module_detail::tier_from(_opt._tier);
            }
            if (_opt._kms.enabled()) {
                // SSE topics: front ends seal, delivery nodes open, under
                // the one provider SNS_KMS names.
                sns::sse_config sc;
                sc._provider = sns::make_sns_kms_provider(
                    _opt._kms, [](const std::string& path, std::string_view what) {
                        return module_detail::read_file(path, what);
                    });
                _sse = std::make_unique<sns::sns_sse>(std::move(sc));
                _service_config._sse = _sse.get();
            }
            if (!_opt._signing_key_file.empty()) {
                _signing_key = sns::signing_key::from_pem(
                    module_detail::read_file(_opt._signing_key_file, "SNS_SIGNING_KEY_FILE"),
                    module_detail::read_file(_opt._signing_cert_file, "SNS_SIGNING_CERT_FILE"));
            }
            _authorizer = std::make_unique<authorizer_type>(
                aws_auth::parse_static_keys(
                    module_detail::read_file(_opt._static_keys_file, "SNS_STATIC_KEYS_FILE")),
                _opt._partition);
            _authorizer->register_service(sns::sns_static_roles());
        } catch (const std::exception& e) {
            return std::string(e.what());
        }
        return std::nullopt;
    }

    void register_groups(Host& host, const service_node::group_space& space) override {
        _self = host.node_id();
        auto pc = internal_client_config();
        pc.timeout = _cluster_opt._propose_timeout + std::chrono::seconds(2);
        pc.max_body_bytes =
            std::max<std::uint64_t>(_opt._max_body_bytes, k_max_segment_body) + std::uint64_t{1024};
        _peers = std::make_unique<kythira::mtls::client>(pc);
        if (_opt.has(layers::role::gateway) && !_opt.has(layers::role::front_end)) {
            // No front end here: each client request goes to one apart.
            _gateway = std::make_unique<sns::gateway_forwarder>(
                _opt._front_end_endpoints,
                [this](const std::string& url, std::string_view path, const std::string& body) {
                    return peer_post(url, path, body);
                });
        }
        if (_opt.has(layers::role::front_end) && !_opt.has(layers::role::delivery)) {
            // No delivery here: confirmations go to a delivery node.
            _handoff = std::make_unique<sns::confirmation_handoff>(
                _opt._delivery_endpoints,
                [this](const std::string& url, std::string_view path, const std::string& body) {
                    return peer_post(url, path, body);
                });
        }
        if (_opt.has(layers::role::segments) &&
            kythira::segment_node_of(_opt._segment_nodes, kythira::host_node_id_text(_self))) {
            // A segment node: it holds the volumes of data nodes without
            // `segments` (Requirement 10.2). A data node creates its volume
            // here at its epoch on first use, so nothing is assigned ahead.
            std::filesystem::create_directories(_cluster_opt._data_dir);
            kythira::segment_volume_service_options vo;
            vo.data_dir = _cluster_opt._data_dir;
            // A volume's files are what a co-located store would write.
            vo.store._max_segment_bytes = k_max_segment_body;
            _volumes = std::make_unique<kythira::segment_volume_service>(vo);
        }
        if (!_opt.has(layers::role::data)) {
            if (!_opt.has(layers::role::front_end) && !_opt.has(layers::role::delivery)) {
                return;  // A gateway or a segment node alone keeps no topic state.
            }
            // No replica here: every commit and read goes to the data
            // nodes' listeners, one remote store per topic group.
            std::vector<sns::topic_group_store> groups;
            for (std::uint32_t g = 0; g < _groups.count(); ++g) {
                _remotes.push_back(std::make_unique<sns::remote_topic_store>(
                    _opt._data_endpoints,
                    [this](const std::string& url, std::string_view path, const std::string& body) {
                        return peer_post(url, path, body);
                    },
                    g, _groups.count()));
                groups.push_back(
                    {._topics = _remotes.back().get(), ._delivery = _remotes.back().get()});
            }
            _grouped = std::make_unique<sns::grouped_topic_store>(_groups, std::move(groups));
            return;
        }
        for (const auto* sub : {"raft", "snapshots"}) {
            std::filesystem::create_directories(_cluster_opt._data_dir / sub);
        }
        // Where the publish log is: where the last in-place move put it
        // (task 10), else on this node's disk with `segments` and on its
        // placed volume without.
        const auto self = kythira::host_node_id_text(_self);
        auto saved = saved_store();
        std::unique_ptr<kythira::segment_store> inner;
        if (saved ? saved->_segment_node == k_local_store : _opt.has(layers::role::segments)) {
            inner = open_local_store();
            _store_epoch = saved ? saved->_epoch : 0;
        } else {
            auto placed = saved ? saved : kythira::assignment_of(volume_assignments(), self);
            if (!placed) {
                throw std::invalid_argument("sns: no segment volume is placed for node " + self);
            }
            inner = open_volume_store(*placed);
            const std::scoped_lock lock(_store_mu);
            _volume = placed;
            _store_epoch = placed->_epoch;
        }
        // Every store call goes through the movable store, so an in-place
        // move can swap what is underneath.
        auto movable = std::make_unique<kythira::movable_segment_store>(std::move(inner));
        _movable = movable.get();
        _segments = std::move(movable);
        // A restore needs the segments its snapshot names: from any peer
        // that has them, checked by size and digest.
        _fetch = [this](const kythira::record_segment_descriptor& d) {
            std::vector<std::string> urls;
            for (const auto& [id, url] : _cluster_opt._peer_endpoints) {
                if (id != _self) {
                    urls.push_back(url);
                }
            }
            if (!_segments->fetch_segment(d, urls, segment_transport())) {
                throw kythira::record_segment_error("sns: no peer served segment " + d._stream +
                                                    " at " + std::to_string(d._first_seq));
            }
        };

        // A replay's read of a tiered segment fetches it from the tier.
        _tier_fetch = [this](const kythira::record_segment_descriptor& d) {
            if (!sns::fetch_from_tier(*_segments, _tier, d)) {
                return false;
            }
            _fetched.note(d._stream, d._first_seq, sns::service_detail::system_now_ms());
            return true;
        };

        check_topic_groups();
        for (std::uint32_t g = 0; g < _groups.count(); ++g) {
            _group_ids.push_back(space.to_host(k_first_group + g));
        }
        _raft = std::make_unique<raft_host>(make_raft_config(host, space));
        if (!_joining) {
            // Each group forms on its placement (every founding voter, or
            // SNS_GROUP_REPLICAS of them in turn); this node creates the
            // groups it is placed in, and a group an evacuation adds it to
            // later arrives through lazy creation (`make_raft_config`).
            for (std::uint32_t g = 0; g < _groups.count(); ++g) {
                auto voters = placement(g);
                if (std::find(voters.begin(), voters.end(), _self) != voters.end()) {
                    _raft->create_group(group_descriptor(g, std::move(voters), {}));
                }
            }
        }
        save_topic_groups();
        // A joining node creates no group: its replicas come when an
        // evacuation adds it, through lazy replica creation
        // (`make_raft_config`).
        _evacuator = std::make_unique<evacuator_type>(*_raft);
        std::vector<sns::topic_group_store> groups;
        for (std::uint32_t g = 0; g < _groups.count(); ++g) {
            _stores.push_back(std::make_unique<store_type>(
                *_raft,
                [this](const kythira::host_node_id& leader, const std::vector<std::byte>& command) {
                    return forward(leader, command);
                },
                _cluster_opt._propose_timeout, sns::topic_group_key(g, _groups.count())));
            groups.push_back({._topics = _stores.back().get(), ._delivery = _stores.back().get()});
        }
        if (partial_placement()) {
            // Not every group has a replica here: a group this node does
            // not serve reads for is reached at the other data nodes, as a
            // front end apart reaches every group.
            std::vector<std::string> others;
            for (const auto& [id, url] : _cluster_opt._peer_endpoints) {
                if (id != _self) {
                    others.push_back(url);
                }
            }
            for (std::uint32_t g = 0; g < _groups.count(); ++g) {
                _remotes.push_back(std::make_unique<sns::remote_topic_store>(
                    others,
                    [this](const std::string& url, std::string_view path, const std::string& body) {
                        return peer_post(url, path, body);
                    },
                    g, _groups.count()));
                // A replica that has not caught up since it started reads
                // as an empty group: the others answer until it has.
                groups[g]._hosted = [this, g] { return serves_reads(g) && _stores[g]->answers(); };
                groups[g]._fallback_topics = _remotes.back().get();
                groups[g]._fallback_delivery = _remotes.back().get();
                // Neither way of reaching the group reads behind what this
                // node committed through the other (`topic_group_store`).
                groups[g]._applied = [this, g] { return _stores[g]->applied_index(); };
                groups[g]._floor = [this, g] {
                    return std::max(_stores[g]->committed_index(), _remotes[g]->seen_index());
                };
                groups[g]._fallback_at_least = [this, g](std::uint64_t index) {
                    _remotes[g]->observe(index);
                };
            }
        }
        _grouped = std::make_unique<sns::grouped_topic_store>(_groups, std::move(groups));
    }

    void start(service_node::module_registry& /*registry*/) override {
        if (_raft) {
            start_raft();
        }
        start_listener();
        start_capacity();
        start_tiering();
    }

    /// The listener stops first, then delivery releases its leases while
    /// the group still runs, so another node takes the partitions at once.
    void drain() override {
        // Nothing starts delivery again behind the drain.
        stop_key_sync();
        if (_capacity) {
            // No machine is added or removed while this node goes.
            _capacity->stop();
        }
        if (_server) {
            _server->stop();
        }
        _handoff.reset();
        if (_runner) {
            _runner->stop();
        }
        if (_membership && _membership->announced()) {
            // The leases are back; take this node out of the member list so
            // the capacity loop stops counting it. It announces again on
            // start.
            static_cast<void>(_membership->leave());
        }
    }

    void stop() override {
        drain();
        stop_tiering();
        stop_moving();
        if (_store_move_thread.joinable()) {
            _store_move_thread.join();
        }
        _driving.store(false, std::memory_order_release);
        if (_driver.joinable()) {
            _driver.join();
        }
        if (_raft) {
            _raft->stop();
        }
        // Everything that refers to the host goes before it.
        _handler.store(nullptr, std::memory_order_release);
        _server.reset();
        _handler_owner.reset();
        _front_end.reset();
        _service.reset();
        _handoff.reset();
        _capacity.reset();
        _runner.reset();
        _membership.reset();
        _worker.reset();
        _key_sync.reset();
        _keyring.reset();
        _evacuator.reset();
        _grouped.reset();
        _stores.clear();
        _remotes.clear();
        _gateway.reset();
        _raft.reset();
        _peers.reset();
        _segments.reset();
        _volumes.reset();
        _started = false;
    }

    /// The API's port once started (tests pass port 0).
    [[nodiscard]] auto api_port() const -> std::uint16_t { return _server ? _server->port() : 0; }

    /// Whether this node leads the home topic group now (the one holding
    /// the delivery member list and the signing keys).
    [[nodiscard]] auto leads() const -> bool { return home() != nullptr && home()->leads(); }

    /// How many topic groups this node leads now.
    [[nodiscard]] auto groups_led() const -> std::size_t {
        return static_cast<std::size_t>(std::count_if(_stores.begin(), _stores.end(),
                                                      [](const auto& s) { return s->leads(); }));
    }

    [[nodiscard]] auto health() const -> service_node::module_health override {
        if (!_started) {
            return {false, "not started"};
        }
        return {true, ""};
    }

    [[nodiscard]] auto metrics() const -> std::vector<service_node::module_metric> override {
        if (!_started) {
            return {};
        }
        const auto t = _runner ? _runner->totals() : sns::delivery_stats{};
        std::vector<service_node::module_metric> out{
            {"requests", static_cast<double>(_requests.load()), {}},
            {"peer_requests", static_cast<double>(_peer_requests.load()), {}},
            {"delivered", static_cast<double>(t._delivered), {}},
            {"delivery_retries", static_cast<double>(t._retried), {}},
            {"dead_lettered", static_cast<double>(t._dead_lettered), {}},
            {"dropped", static_cast<double>(t._dropped), {}},
            {"leases_acquired", static_cast<double>(t._leases_acquired), {}},
            {"leases_lost", static_cast<double>(t._leases_lost), {}},
            {"commits_held", static_cast<double>(t._commits_held), {}},
            {"delivery_latency_samples", static_cast<double>(t._latency_samples), {}},
        };
        if (_membership) {
            out.push_back({"membership_reports", static_cast<double>(_membership->reports()), {}});
        }
        if (_key_sync) {
            out.push_back(
                {"signing_keys_committed", static_cast<double>(_keys_committed.load()), {}});
            out.push_back(
                {"signing_keys_unopened", static_cast<double>(_keys_unopened.load()), {}});
        }
        if (_capacity) {
            out.push_back({"capacity_rounds", static_cast<double>(_capacity->rounds()), {}});
        }
        if (_tier.configured()) {
            const std::scoped_lock lock(_tier_mu);
            out.push_back({"tier_segments_sealed", static_cast<double>(_tier_stats._sealed), {}});
            out.push_back({"tier_segments_tiered", static_cast<double>(_tier_stats._tiered), {}});
            out.push_back({"tier_objects_deleted", static_cast<double>(_tier_stats._deleted), {}});
            out.push_back({"tier_copies_evicted", static_cast<double>(_tier_stats._evicted), {}});
            out.push_back({"tier_failures", static_cast<double>(_tier_stats._failures), {}});
        }
        if (_volumes) {
            out.push_back({"segment_volumes", static_cast<double>(_volumes->volumes().size()), {}});
        }
        {
            const std::scoped_lock lock(_store_mu);
            out.push_back({"publish_log_on_volume", _volume ? 1.0 : 0.0, {}});
        }
        out.push_back({"topic_groups", static_cast<double>(_groups.count()), {}});
        out.push_back(
            {"topic_group_count_refusals", static_cast<double>(_group_count_refusals.load()), {}});
        if (!_stores.empty()) {
            std::uint64_t forwarded = 0;
            std::uint64_t failures = 0;
            for (const auto& st : _stores) {
                forwarded += st->forwarded_count();
                failures += st->forward_failures();
            }
            out.push_back({"proposals_forwarded", static_cast<double>(forwarded), {}});
            out.push_back({"forward_failures", static_cast<double>(failures), {}});
            out.push_back({"topic_groups_led", static_cast<double>(groups_led()), {}});
            std::size_t served = 0;
            for (std::uint32_t g = 0; g < _groups.count(); ++g) {
                served += serves_reads(g) ? 1U : 0U;
            }
            out.push_back({"topic_groups_served", static_cast<double>(served), {}});
            out.push_back({"raft_term_sum", service_node::raft_term_sum(*_raft), {}});
        }
        if (!_remotes.empty()) {
            std::uint64_t commits = 0;
            std::uint64_t failures = 0;
            for (const auto& r : _remotes) {
                commits += r->commits();
                failures += r->failures();
            }
            out.push_back({"remote_commits", static_cast<double>(commits), {}});
            out.push_back({"remote_failures", static_cast<double>(failures), {}});
        }
        if (_handoff) {
            out.push_back({"confirmations_handed", static_cast<double>(_handoff->handed()), {}});
            out.push_back({"confirmations_dropped", static_cast<double>(_handoff->dropped()), {}});
        }
        if (_gateway) {
            out.push_back({"gateway_calls", static_cast<double>(_gateway->calls()), {}});
            out.push_back({"gateway_failures", static_cast<double>(_gateway->failures()), {}});
        }
        return out;
    }

private:
    /// The largest segment the store writes, and so the largest body a peer
    /// fetch answers.
    static constexpr std::uint64_t k_max_segment_body = std::uint64_t{64} * 1024 * 1024;
    static constexpr std::int64_t k_day_ms = std::int64_t{24} * 60 * 60 * 1000;
    /// How often a node reads the shared signing keys once it has one; a
    /// rotated key starts signing a minute after it is added
    /// (`signing_share_config::_activation_ms`), well after every node read
    /// it.
    static constexpr std::chrono::milliseconds k_key_sync_interval{10'000};
    /// How often a node without a key tries again, and the least time
    /// between two reads a certificate lookup asks for.
    static constexpr std::chrono::milliseconds k_key_retry_interval{200};
    /// How long a request for a certificate the keyring lacks waits for
    /// the shared keys to be read again.
    static constexpr std::chrono::milliseconds k_key_lookup_wait{2000};
    /// How long a data node lets a remote read wait for its replica to
    /// reach the index the caller has seen.
    static constexpr std::chrono::milliseconds k_read_wait{2000};
    /// What a gateway's call adds to the client's body: the request line,
    /// headers and principal around it.
    static constexpr std::uint64_t k_call_overhead = std::uint64_t{256} * 1024;
    /// How long a data node waits at start for its segment node to open
    /// its volume.
    static constexpr std::chrono::seconds k_volume_wait{30};

    void start_raft() {
        _raft->start();
        _driving = true;
        _driver = std::thread([this] {
            while (_driving.load(std::memory_order_acquire)) {
                try {
                    (void)_raft->tick();
                } catch (const std::exception& e) {
                    std::cerr << "sns: tick failed: " << e.what() << std::endl;
                }
                std::this_thread::sleep_for(_cluster_opt._tick_interval);
            }
        });
    }

    /// The delivery layer's capacity loop (KYTHIRA_SNS_CAPACITY=delivery,
    /// data nodes only): it acts while this replica leads the home topic
    /// group, on the member list the replica holds.
    void start_capacity() {
        if (!_opt._capacity._enabled || home() == nullptr) {
            return;
        }
        auto& store = *home();
        sns::delivery_member_list list{
            ._propose =
                [&store](std::vector<std::byte> c) -> std::optional<std::vector<std::byte>> {
                const auto r =
                    store.submit(sns::layer_membership_command{._command = std::move(c)});
                if (!r) {
                    return std::nullopt;
                }
                return std::vector<std::byte>{std::byte{
                    r->_status == sns::apply_status::ok ? std::uint8_t{1} : std::uint8_t{0}}};
            },
            ._read = [&store] { return store.layer_members(); },
            ._leading = [&store] { return store.leads(); },
            ._term = [&store] { return store.term(); }};
        // Delivery nodes report every SNS_MEMBERSHIP_INTERVAL_MS (the same
        // setting across the cluster); three missed reports and a margin
        // make a member stale, as Redis's gateways do.
        const auto stale_after = std::chrono::milliseconds(3 * _opt._membership_interval_ms + 2000);
        _capacity = make_delivery_capacity_loop(_opt._capacity, _opt._placement_group, stale_after,
                                                std::move(list), _cluster_opt._log_level);
        if (_capacity) {
            _capacity->start();
        }
    }

    /// The archive tiering pass (task 8), on data nodes with SNS_TIER_BUCKET:
    /// every SNS_TIER_INTERVAL_MS, for each topic group, it uploads and
    /// deletes objects while this replica leads that group, and evicts
    /// fetched copies on any.
    void start_tiering() {
        if (_stores.empty() || !_tier.configured()) {
            return;
        }
        _tiering.store(true, std::memory_order_release);
        _tier_thread = std::thread([this] {
            std::vector<sns::tiering_group> groups;
            for (const auto& st : _stores) {
                auto& store = *st;
                sns::tiering_group group;
                group._candidates = [&store](std::int64_t before) {
                    return store.tier_candidates(before);
                };
                group._to_seal = [&store](std::int64_t before) {
                    return store.seal_candidates(before);
                };
                group._tiered = [&store] { return store.tiered_segments(); };
                group._untiered = [&store] { return store.untiered(); };
                group._propose = [&store](const sns::topic_command& c) {
                    const auto r = store.submit(c);
                    return r && r->_status == sns::apply_status::ok;
                };
                groups.push_back(std::move(group));
            }
            const sns::tiering_config config{._tier_after_ms = _opt._tier._after_ms,
                                             ._keep_fetched_ms = _opt._tier._keep_fetched_ms};
            std::unique_lock lock(_tier_mu);
            while (_tiering.load(std::memory_order_acquire)) {
                lock.unlock();
                sns::tiering_stats total;
                bool failed = false;
                for (std::size_t g = 0; g < groups.size(); ++g) {
                    try {
                        total += sns::tiering_pass(groups[g], *_segments, _tier, _fetched, config,
                                                   _stores[g]->leads(),
                                                   sns::service_detail::system_now_ms());
                    } catch (const std::exception& e) {
                        std::cerr << "sns: tiering pass failed: " << e.what() << std::endl;
                        failed = true;
                    }
                }
                lock.lock();
                _tier_stats += total;
                if (failed) {
                    ++_tier_stats._failures;
                }
                _tier_wake.wait_for(lock, std::chrono::milliseconds(_opt._tier._interval_ms),
                                    [this] { return !_tiering.load(std::memory_order_acquire); });
            }
        });
    }

    void stop_tiering() {
        {
            const std::scoped_lock lock(_tier_mu);
            _tiering.store(false, std::memory_order_release);
        }
        _tier_wake.notify_all();
        if (_tier_thread.joinable()) {
            _tier_thread.join();
        }
    }

    /// The topic state the handlers and delivery use: the replica here, or
    /// the data nodes.
    [[nodiscard]] auto topics() -> sns::topic_store& { return *_grouped; }
    [[nodiscard]] auto delivery() -> sns::delivery_state& { return *_grouped; }

    /// The home group's replica here; null on a node without the data role.
    [[nodiscard]] auto home() const -> store_type* {
        return _stores.empty() ? nullptr : _stores[sns::k_home_topic_group].get();
    }

    void start_listener() {
        https::server_config hc;
        hc.bind_address = _opt._listen_host;
        hc.port = _opt._listen_port;
        hc.tls_cert_path = _opt._tls_cert_path;
        hc.tls_key_path = _opt._tls_key_path;
        hc.insecure_plaintext = _opt._allow_plaintext;
        // A front end reads a gateway's call, the client's body and its
        // wrapping; the front end still refuses a client body over the
        // limit itself.
        hc.max_body_bytes = _opt._max_body_bytes + k_call_overhead;
        // The links and the certificate URL name the endpoint, which may
        // need the port the listener picks, so the handler is bound late;
        // a request before it is answered 503.
        _server = std::make_unique<https::server>(
            hc,
            [this](const https::request& req, const https::request_context& ctx) {
                if (auto* h = _handler.load(std::memory_order_acquire)) {
                    ++_requests;
                    return (*h)(req, ctx);
                }
                https::response r{boost::beast::http::status::service_unavailable, req.version()};
                r.prepare_payload();
                return r;
            },
            [](bool warning, std::string_view message) {
                std::cerr << "sns: listener: " << (warning ? "warning: " : "") << message
                          << std::endl;
            });
        _server->start();
        const auto endpoint =
            (_opt._endpoint.empty() ? std::string(_opt._allow_plaintext ? "http" : "https") +
                                          "://localhost:" + std::to_string(_server->port())
                                    : _opt._endpoint) +
            "/";

        sns::front_end_config fc;
        fc._region = _opt._region;
        fc._partition = _opt._partition;
        fc._max_body = _opt._max_body_bytes;
        _front_end = std::make_unique<front_end_type>(fc, *_authorizer);
        if (_opt.has(layers::role::front_end) || _opt.has(layers::role::delivery)) {
            start_api(endpoint);
        }
        _handler_owner = std::make_unique<handler_type>(*_front_end);
        bind_handler();
        announce(endpoint);
    }

    /// The topic API on a front end, delivery on a delivery node; both
    /// need the signing keyring (the certificate served, the notifications
    /// signed).
    void start_api(const std::string& endpoint) {
        sns::keyring_config kc;
        kc._cert_base_url = endpoint;
        _keyring = std::make_unique<sns::signing_keyring>(kc);
        const auto now_ms = sns::service_detail::system_now_ms();
        const auto common_name = "sns." + _opt._region + ".kythira";
        if (_signing_key) {
            _keyring->add(*_signing_key, now_ms);
        } else if (_opt._forward_secret.empty()) {
            // A node alone: its own key, new each start.
            _keyring->add(sns::signing_key::generate(common_name, now_ms / 1000), now_ms);
        } else {
            // One key for every node, sealed in the topic state; delivery
            // starts once it is here (`start_key_sync`).
            _key_sync = std::make_unique<sns::signing_key_sync>(
                *_keyring,
                sns::signing_share_config{
                    ._secret = _opt._forward_secret,
                    ._common_name = common_name,
                    ._rotate_ms =
                        static_cast<std::int64_t>(_opt._signing_key_rotate_days) * k_day_ms},
                [this] { return delivery().signing_keys(); },
                [this](const sns::topic_command& c) { return delivery().submit(c); },
                [] { return sns::service_detail::system_now_ms(); });
        }

        if (_opt.has(layers::role::delivery)) {
            _delivery_config._owner = kythira::host_node_id_text(_self);
            _delivery_config._region = _opt._region;
            _delivery_config._partition = _opt._partition;
            _delivery_config._public_endpoint = endpoint;
            sns::use_keyring(_delivery_config, *_keyring);
            if (_sse) {
                sns::use_sse(_delivery_config, *_sse);
            }
            _worker =
                std::make_unique<sns::delivery_worker>(delivery(), _targets, _delivery_config);
            _runner = std::make_unique<sns::delivery_runner>(
                *_worker, std::chrono::milliseconds(_opt._delivery_idle_ms));
            // The delivery layer's member list (Requirement 10.4): this
            // node's backlog and latency for the capacity loop, and the
            // drain state it follows.
            _membership = std::make_unique<sns::delivery_membership>(
                delivery(), *_worker,
                sns::delivery_member_config{
                    ._id = kythira::host_node_id_text(_self),
                    ._address = listener_url(),
                    ._placement_group = _opt._placement_group,
                    ._interval = std::chrono::milliseconds(_opt._membership_interval_ms)});
            _runner->set_after_pass(
                [this](const sns::delivery_stats& t) { _membership->after_pass(t); });
        }
        if (!_opt.has(layers::role::front_end)) {
            return;
        }

        auto sc = _service_config;
        sc._on_confirmation_needed = [this](const sns::topic_record& t,
                                            const sns::subscription_record& s) {
            if (_runner) {
                _runner->post([this, t, s] { send_confirmation(t, s); });
                return;
            }
            // The index the Subscribe commit reached here, which the
            // delivery node's read of the subscription must reach too.
            // It went through whichever way reached the group then.
            const auto g = _groups.group_of_id(s._id);
            auto index = _remotes.empty() ? std::uint64_t{0} : _remotes[g]->seen_index();
            if (!_stores.empty()) {
                index =
                    std::max({index, _stores[g]->applied_index(), _stores[g]->committed_index()});
            }
            _handoff->post({._subscription_id = s._id, ._min_index = index});
        };
        _service = std::make_unique<sns::sns_service>(topics(), sc);
        _service->attach(*_front_end);
        _front_end->set_public_route(sns::chain_routes(
            {certificate_route(),
             sns::subscription_link_route(*_service, _opt._region, _opt._partition),
             sns::unsubscribe_link_route(*_service, _opt._region, _opt._partition)}));
    }

    /// The certificates of the keyring, and with a shared key one more
    /// read of the topic state when a certificate is asked for that the
    /// keyring lacks. The first shared key signs at once, so a delivery
    /// node can name a certificate before this front end's sync has read
    /// it: a subscriber that fetched it then was refused, and validators
    /// fetch it on the first message they see.
    auto certificate_route()
        -> std::function<std::optional<sns::front_end_response>(const sns::front_end_request&)> {
        auto serve = sns::certificate_route(*_keyring);
        return [this, serve](
                   const sns::front_end_request& req) -> std::optional<sns::front_end_response> {
            if (auto r = serve(req)) {
                return r;
            }
            if (!_key_sync || !sns::signing_keyring::names_certificate(req._path)) {
                return std::nullopt;
            }
            const auto deadline = std::chrono::steady_clock::now() + k_key_lookup_wait;
            while (sync_keys_now(deadline)) {
                if (auto r = serve(req)) {
                    return r;
                }
            }
            return std::nullopt;
        };
    }

    /// Has the key thread run one more step, started after this call, and
    /// waits for it; false at the deadline or when the thread stops.
    /// Requests coalesce: callers waiting together share the step.
    auto sync_keys_now(std::chrono::steady_clock::time_point deadline) -> bool {
        std::unique_lock lock(_key_mutex);
        // A step already running may have read before the caller's key
        // went in: wait for the one after it.
        const auto target = _key_steps_done + (_key_step_running ? 2 : 1);
        _key_wanted = true;
        _key_cv.notify_all();
        return _key_cv.wait_until(lock, deadline, [&] {
            return _key_steps_done >= target || !_key_syncing.load(std::memory_order_acquire);
        }) && _key_syncing.load(std::memory_order_acquire);
    }

    void send_confirmation(const sns::topic_record& t, const sns::subscription_record& s) {
        const auto r = sns::send_confirmation(_targets, _delivery_config, t, s);
        if (r._outcome != sns::delivery_outcome::delivered) {
            std::cerr << "sns: the confirmation to " << s._endpoint
                      << " was not delivered: " << r._error_code << std::endl;
        }
    }

    /// A front end's hand-off, on the delivery thread: read the
    /// subscription back at or after the front end's index, and confirm it
    /// if it is still pending.
    void confirm_handed(const sns::confirm_request& c) {
        const auto g = _groups.group_of_id(c._subscription_id);
        if (!_remotes.empty()) {
            // Also the floor a replica here must reach before it answers.
            _remotes[g]->observe(c._min_index);
        }
        if (local_group(g)) {
            (void)_stores[g]->wait_applied(c._min_index, k_read_wait);
        }
        if (const auto p = sns::pending_confirmation(topics(), c._subscription_id)) {
            send_confirmation(p->first, p->second);
        }
    }

    /// Binds the listener's routes to the layers this node runs.
    void bind_handler() {
        if (!_stores.empty()) {
            _handler_owner->set_internal(
                _opt._forward_secret,
                [this](const std::vector<std::byte>& command)
                    -> std::optional<sns::forward::committed> {
                    ++_peer_requests;
                    // The command names its group; the group's leader
                    // proposes it.
                    std::uint32_t g = 0;
                    try {
                        g = _groups.group_of(sns::decode_command(command));
                    } catch (const std::exception&) {
                        return std::nullopt;
                    }
                    return _stores[g]->propose_here(command);
                },
                [this](const std::string& stream, std::uint64_t first_seq, std::uint64_t length) {
                    ++_peer_requests;
                    return _segments->read_segment_bytes(stream, first_seq, length);
                });
            _handler_owner->set_query([this](std::string_view body) -> std::optional<std::string> {
                ++_peer_requests;
                const auto* p = reinterpret_cast<const std::byte*>(body.data());
                const auto q = sns::decode_read(std::span<const std::byte>(p, body.size()));
                // A caller routing over another group count would look in
                // the wrong groups: refused, loudly, rather than answered
                // "not found".
                const auto count = q._groups == 0 ? 1U : q._groups;
                if (count != _groups.count()) {
                    ++_group_count_refusals;
                    std::cerr << "sns: a read routed over " << count
                              << " topic groups refused: this cluster has " << _groups.count()
                              << " (SNS_TOPIC_GROUPS must match on every node)" << std::endl;
                    return std::nullopt;
                }
                auto& store = *_stores.at(q._group);
                if (!serves_reads(q._group) || !store.wait_applied(q._min_index, k_read_wait)) {
                    return std::nullopt;
                }
                const auto out = sns::answer_read(store, store, q);
                return std::string(reinterpret_cast<const char*>(out.data()), out.size());
            });
        }
        if (!_stores.empty() && !_opt._forward_secret.empty()) {
            _handler_owner->set_membership(
                _opt._forward_secret,
                [this, h = membership_handlers()](std::string_view path, std::string_view body) {
                    ++_peer_requests;
                    auto a = sns::membership::serve(h, path, body);
                    return std::pair{a.status, std::move(a.body)};
                });
        }
        if (_volumes) {
            _handler_owner->set_volumes(_opt._forward_secret,
                                        [this](const std::vector<std::byte>& request) {
                                            ++_peer_requests;
                                            return _volumes->handle(request);
                                        });
        }
        // The client API: on a node with the gateway role only; a data node
        // apart serves its peers alone.
        _handler_owner->set_client_api(_opt.has(layers::role::gateway));
        if (_opt.has(layers::role::front_end) && !_opt._forward_secret.empty()) {
            _handler_owner->set_calls(_opt._forward_secret);
        }
        if (_gateway) {
            _handler_owner->set_gateway([this](const sns::front_end_request& req) {
                return _gateway->serve(*_front_end, req);
            });
        }
        if (_runner && !_opt._forward_secret.empty()) {
            _handler_owner->set_confirmations(_opt._forward_secret,
                                              [this](const sns::confirm_request& c) {
                                                  ++_peer_requests;
                                                  _runner->post([this, c] { confirm_handed(c); });
                                                  return true;
                                              });
        }
        // Over TLS with a peer CA, callers are held to their layer
        // identities (Requirement 10.5); otherwise the HMAC alone.
        if (!_opt._allow_plaintext && !_cluster_opt._peer_ca.empty()) {
            _handler_owner->set_peer_check(sns::identity_peer_check(
                sns::internal_route_guard(_opt._identity_cluster, _opt._forward_secret)));
        }
        _handler.store(_handler_owner.get(), std::memory_order_release);
        if (_key_sync) {
            start_key_sync();
        } else if (_runner) {
            _runner->start();
        }
    }

    /// Keeps the keyring in line with the shared keys: quickly until the
    /// first is here (then delivery starts), then every
    /// `k_key_sync_interval` for rotations.
    void start_key_sync() {
        _key_syncing.store(true, std::memory_order_release);
        _key_thread = std::thread([this] {
            bool started = false;
            while (_key_syncing.load(std::memory_order_acquire)) {
                const auto step_started = std::chrono::steady_clock::now();
                {
                    const std::scoped_lock lock(_key_mutex);
                    _key_step_running = true;
                    _key_wanted = false;
                }
                bool have = false;
                try {
                    have = _key_sync->step();
                    _keys_committed.store(_key_sync->committed());
                    _keys_unopened.store(_key_sync->unopened());
                } catch (const std::exception& e) {
                    std::cerr << "sns: signing key sync failed: " << e.what() << std::endl;
                }
                if (have && !started) {
                    started = true;
                    if (_runner) {
                        _runner->start();
                    }
                }
                const auto wait = have ? k_key_sync_interval : k_key_retry_interval;
                const auto until = std::chrono::steady_clock::now() + wait;
                std::unique_lock lock(_key_mutex);
                _key_step_running = false;
                ++_key_steps_done;
                _key_cv.notify_all();
                // A certificate lookup that missed asks for the next step
                // early, but no sooner than the retry interval, so requests
                // for unknown certificates cannot drive reads any faster.
                _key_cv.wait_until(lock, until, [&] {
                    return !_key_syncing.load(std::memory_order_acquire) || _key_wanted;
                });
                if (_key_wanted) {
                    _key_cv.wait_until(lock, step_started + k_key_retry_interval, [&] {
                        return !_key_syncing.load(std::memory_order_acquire);
                    });
                }
            }
        });
    }

    void stop_key_sync() {
        {
            const std::scoped_lock lock(_key_mutex);
            _key_syncing.store(false, std::memory_order_release);
            _key_cv.notify_all();
        }
        if (_key_thread.joinable()) {
            _key_thread.join();
        }
    }

    void announce(const std::string& endpoint) {
        _started = true;
        std::cout << "sns " << kythira::host_node_id_text(_self)
                  << " ready: roles=" << _opt._roles.to_string()
                  << " nodes=" << std::max<std::size_t>(1, _cluster_opt._voters.size())
                  << " api=" << _server->port() << (_opt._allow_plaintext ? " (http)" : " (https)")
                  << " links on " << endpoint << std::endl;
    }

    bool _standalone;
    sns::sns_node_options _opt;
    cluster_options _cluster_opt;
    sns::service_config _service_config;
    sns::delivery_targets _targets;
    sns::delivery_config _delivery_config;
    std::optional<sns::signing_key> _signing_key;
    /// SSE's key provider and key cache (SNS_KMS), when set.
    std::unique_ptr<sns::sns_sse> _sse;
    kythira::host_node_id _self{};

    std::unique_ptr<authorizer_type> _authorizer;
    /// The publish log: on this node's disk with `segments`, else its
    /// volume on a segment node.
    std::unique_ptr<kythira::segment_store> _segments;
    /// The volumes this node holds for data nodes, on a segment node.
    std::unique_ptr<kythira::segment_volume_service> _volumes;
    /// Where this replica's volume is, without `segments`.
    std::optional<kythira::volume_assignment> _volume;
    /// `_segments` as the movable store it is, for an in-place move.
    kythira::movable_segment_store* _movable = nullptr;
    /// The publish log record's epoch: the volume's writer epoch, or the
    /// last move's on this node's disk.
    std::uint64_t _store_epoch = 0;
    /// Guards `_volume`, `_store_epoch` and the move's status.
    mutable std::mutex _store_mu;
    std::atomic<bool> _store_moving{false};
    /// Set by the release call: this replica answers no more reads.
    std::atomic<bool> _released{false};
    std::thread _store_move_thread;
    std::string _store_move_status = R"({"state":"idle"})";
    sns::segment_fetcher _fetch;
    /// The archive tier (SNS_TIER_*), its fetch-back and its pass.
    sns::tier_store _tier;
    sns::tier_fetcher _tier_fetch;
    sns::fetched_segments _fetched;
    mutable std::mutex _tier_mu;
    std::condition_variable _tier_wake;
    std::atomic<bool> _tiering{false};
    std::thread _tier_thread;
    sns::tiering_stats _tier_stats;
    std::unique_ptr<kythira::mtls::client> _peers;
    std::unique_ptr<raft_host> _raft;
    /// Where topics go (SNS_TOPIC_GROUPS) and each group's host id.
    sns::topic_groups _groups{1};
    std::vector<std::uint64_t> _group_ids;
    /// Reads refused for routing over another group count.
    std::atomic<std::uint64_t> _group_count_refusals{0};
    /// A data node that joins the group rather than forming it (task 10).
    bool _joining = false;
    using evacuator_type = kythira::replica_evacuator<raft_host>;
    std::unique_ptr<evacuator_type> _evacuator;
    std::mutex _moving_mutex;
    std::condition_variable _moving_wake;
    std::atomic<bool> _moving{false};
    std::thread _moving_thread;
    mutable std::mutex _pass_mutex;
    std::string _last_action;
    std::string _last_error;
    /// Each topic group's replica here, on a data node.
    std::vector<std::unique_ptr<store_type>> _stores;
    /// Each topic group over SNS_DATA_ENDPOINTS, on a node without the
    /// data role.
    std::vector<std::unique_ptr<sns::remote_topic_store>> _remotes;
    /// Every group, as the handlers and delivery see them.
    std::unique_ptr<sns::grouped_topic_store> _grouped;
    std::unique_ptr<sns::gateway_forwarder> _gateway;
    /// Confirmations to the delivery nodes, on a front end without the
    /// delivery role.
    std::unique_ptr<sns::confirmation_handoff> _handoff;
    std::unique_ptr<sns::signing_keyring> _keyring;
    /// The shared signing key's sync, without SNS_SIGNING_KEY_FILE and
    /// with a forward secret, and its thread.
    std::unique_ptr<sns::signing_key_sync> _key_sync;
    std::atomic<bool> _key_syncing{false};
    std::thread _key_thread;
    /// Lets a certificate lookup wake the key thread and wait for its step.
    std::mutex _key_mutex;
    std::condition_variable _key_cv;
    std::uint64_t _key_steps_done = 0;
    bool _key_step_running = false;
    bool _key_wanted = false;
    std::atomic<std::uint64_t> _keys_committed{0};
    std::atomic<std::uint64_t> _keys_unopened{0};
    std::unique_ptr<sns::delivery_worker> _worker;
    std::unique_ptr<sns::delivery_runner> _runner;
    std::unique_ptr<sns::delivery_membership> _membership;
    /// The delivery layer's capacity loop, on data nodes that run one.
    std::unique_ptr<sns::delivery_capacity_loop_base> _capacity;
    std::unique_ptr<sns::sns_service> _service;
    std::unique_ptr<front_end_type> _front_end;
    std::unique_ptr<handler_type> _handler_owner;
    std::atomic<handler_type*> _handler{nullptr};
    std::unique_ptr<https::server> _server;

    std::atomic<bool> _driving{false};
    std::thread _driver;
    bool _started = false;
    std::atomic<std::uint64_t> _requests{0};
    std::atomic<std::uint64_t> _peer_requests{0};

    /// An internal client: over TLS it checks the callee against the peer
    /// CA; the HMAC authenticates the caller.
    [[nodiscard]] auto internal_client_config() const -> kythira::mtls::client_config {
        kythira::mtls::client_config c;
        c.ca_path = _cluster_opt._peer_ca;
        c.plaintext = _opt._allow_plaintext;
        c.client_certificate = !_opt._allow_plaintext && !_opt._tls_cert_path.empty();
        c.cert_path = _opt._tls_cert_path;
        c.key_path = _opt._tls_key_path;
        return c;
    }

    void read_cluster_options(const service_node::env_lookup& env,
                              const service_node::node_config& nc) {
        using module_detail::millis;
        _cluster_opt = cluster_options{};
        auto& c = _cluster_opt;
        c._data_dir = nc.data_dir / data_subdir();
        if (_opt._capacity._node_port == 0) {
            // New delivery nodes listen for Raft where this one does.
            _opt._capacity._node_port = nc.raft_port;
        }
        const bool data = _opt.has(layers::role::data);
        if (data) {
            // KYTHIRA_NODE_PEERS names the group's voters; a node without
            // the data role holds no replica and reaches the voters through
            // SNS_DATA_ENDPOINTS instead.
            for (const auto& p : nc.peers) {
                c._voters.push_back(module_detail::peer_id("KYTHIRA_NODE_PEERS", p.id));
            }
        }
        c._self = module_detail::peer_id("KYTHIRA_NODE_ID", nc.node_id);
        c._founding = c._voters;
        if (const auto v = env("SNS_DATA_VOTERS"); v && !v->empty() && data) {
            c._founding.clear();
            std::stringstream in(*v);
            std::string item;
            while (std::getline(in, item, ',')) {
                const auto id = module_detail::peer_id("SNS_DATA_VOTERS", item);
                if (std::find(c._voters.begin(), c._voters.end(), id) == c._voters.end()) {
                    throw std::invalid_argument("SNS_DATA_VOTERS names " + item +
                                                ", which KYTHIRA_NODE_PEERS does not");
                }
                if (std::find(c._founding.begin(), c._founding.end(), id) == c._founding.end()) {
                    c._founding.push_back(id);
                }
            }
            if (c._founding.empty()) {
                throw std::invalid_argument("SNS_DATA_VOTERS names no node");
            }
        }
        if (const auto v = env("SNS_PEER_ENDPOINTS"); v && !v->empty()) {
            c._peer_endpoints = module_detail::parse_endpoints(*v);
        } else if (c._voters.size() > 1) {
            if (_opt._listen_port == 0) {
                throw std::invalid_argument(
                    "SNS_PEER_ENDPOINTS is required when SNS_LISTEN picks its port (0)");
            }
            const std::string scheme = _opt._allow_plaintext ? "http://" : "https://";
            for (std::size_t i = 0; i < nc.peers.size(); ++i) {
                const auto& host = nc.peers[i].host;
                const bool v6 = host.find(':') != std::string::npos;
                c._peer_endpoints[c._voters[i]] = scheme + (v6 ? "[" + host + "]" : host) + ":" +
                                                  std::to_string(_opt._listen_port);
            }
        }
        for (const auto& id : c._voters) {
            if (c._voters.size() > 1 && !c._peer_endpoints.contains(id)) {
                throw std::invalid_argument("SNS_PEER_ENDPOINTS does not name node " +
                                            kythira::host_node_id_text(id));
            }
        }
        c._peer_ca = env("SNS_PEER_CA").value_or("");
        if (!_opt._allow_plaintext && (c._voters.size() > 1 || !data) && c._peer_ca.empty()) {
            throw std::invalid_argument(
                "SNS_PEER_CA (or KYTHIRA_NODE_TLS_CA) is required to call other nodes over TLS");
        }
        c._propose_timeout = millis(env, "SNS_PROPOSE_TIMEOUT_MS", c._propose_timeout);
        c._tick_interval = millis(env, "KYTHIRA_TICK_INTERVAL_MS", c._tick_interval);
        c._election_timeout_min =
            millis(env, "KYTHIRA_ELECTION_TIMEOUT_MIN_MS", c._election_timeout_min);
        c._election_timeout_max =
            millis(env, "KYTHIRA_ELECTION_TIMEOUT_MAX_MS", c._election_timeout_max);
        if (c._election_timeout_min > c._election_timeout_max) {
            throw std::invalid_argument(
                "the election timeout minimum exceeds its maximum (KYTHIRA_ELECTION_TIMEOUT_*_MS)");
        }
        c._heartbeat_interval = millis(env, "KYTHIRA_HEARTBEAT_INTERVAL_MS", c._heartbeat_interval);
        c._rpc_timeout = millis(env, "KYTHIRA_RPC_TIMEOUT_MS", c._rpc_timeout);
        c._log_level = module_detail::parse_log_level(env("KYTHIRA_LOG_LEVEL").value_or("info"));
    }

    auto make_raft_config(Host& host, const service_node::group_space& space) -> raft_config {
        const auto raft_dir = _cluster_opt._data_dir / "raft";
        raft_config cfg{
            .node_id = _self,
            .network_client = typename types::network_client_type{host.client()},
            .network_server = host.server_for(space),
            .store_factory =
                [raft_dir](const std::uint64_t& group) {
                    return
                        typename types::persistence_engine_type{raft_dir / std::to_string(group)};
                },
            .on_group_destroyed = {},
        };
        cfg.state_machine_factory = [this](const std::uint64_t& group) {
            typename types::state_machine_type sm(_segments.get(), _fetch);
            sm.set_tier_fetcher(_tier_fetch);
            // Group g of n hands out the ids that name it.
            sm.set_id_space(_groups.id_space(group_index(group)));
            return sm;
        };
        // The topic groups are fixed when the cluster forms; nothing splits
        // or merges them.
        cfg.automatic_split_merge_enabled = false;
        cfg.hibernation = kythira::hibernation_mode::off;
        cfg.logger = kythira::console_logger{_cluster_opt._log_level};
        cfg.logger_factory = [level = _cluster_opt._log_level](const std::uint64_t&) {
            return kythira::console_logger{level};
        };
        cfg.config._election_timeout_min = _cluster_opt._election_timeout_min;
        cfg.config._election_timeout_max = _cluster_opt._election_timeout_max;
        cfg.config._heartbeat_interval = _cluster_opt._heartbeat_interval;
        cfg.config._rpc_timeout = _cluster_opt._rpc_timeout;
        cfg.config._snapshot_staging_directory = _cluster_opt._data_dir / "snapshots";
        if (_joining || partial_placement()) {
            // The group's descriptor for the replica a leader's first
            // message creates here. Its voters seed nothing that matters
            // (the leader's configuration replaces them); this node is a
            // learner until promoted, so it never campaigns first.
            cfg.lookup_descriptor =
                [this](
                    const std::uint64_t& g) -> std::optional<typename raft_host::descriptor_type> {
                const auto it = std::find(_group_ids.begin(), _group_ids.end(), g);
                if (it == _group_ids.end()) {
                    return std::nullopt;
                }
                const auto index = static_cast<std::uint32_t>(it - _group_ids.begin());
                return group_descriptor(index, placement(index), {_self});
            };
        }
        return cfg;
    }

    /// Topic group `g`'s descriptor: its key range among the groups, and
    /// the voters and learners given.
    [[nodiscard]] auto group_descriptor(std::uint32_t g, std::vector<kythira::host_node_id> voters,
                                        std::vector<kythira::host_node_id> learners) const ->
        typename raft_host::descriptor_type {
        const auto r = sns::topic_group_range_of(g, _groups.count());
        return typename raft_host::descriptor_type{
            ._group_id = _group_ids.at(g),
            ._range = kythira::shard_range<std::string>{._start = r._start, ._end = r._end},
            ._epoch = kythira::shard_epoch{},
            ._voters = std::move(voters),
            ._learners = std::move(learners),
            ._leader_hint = std::nullopt};
    }

    /// Group `g`'s founding voters: SNS_GROUP_REPLICAS of the founding
    /// voters in turn, or all of them (this node alone with none named).
    [[nodiscard]] auto placement(std::uint32_t g) const -> std::vector<kythira::host_node_id> {
        auto voters = _cluster_opt._founding;
        if (voters.empty()) {
            voters.push_back(_self);
        }
        return sns::topic_group_placement(g, std::move(voters), _opt._group_replicas);
    }

    /// Whether some groups form without some founding voters, so a data
    /// node may lack a replica of a group and reach it remotely.
    [[nodiscard]] auto partial_placement() const -> bool {
        return _opt._group_replicas != 0 && _opt._group_replicas < _cluster_opt._founding.size();
    }

    /// Whether group `g`'s reads and commits go to this node's replica: it
    /// serves reads there, or no group is placed apart from it.
    [[nodiscard]] auto local_group(std::uint32_t g) const -> bool {
        return !_stores.empty() && (_remotes.empty() || serves_reads(g));
    }

    /// The topic group a host group id is; 0 for one that is none.
    [[nodiscard]] auto group_index(std::uint64_t host_group) const -> std::uint32_t {
        const auto it = std::find(_group_ids.begin(), _group_ids.end(), host_group);
        return it == _group_ids.end() ? 0U : static_cast<std::uint32_t>(it - _group_ids.begin());
    }

    /// The file recording how many topic groups the cluster formed with.
    [[nodiscard]] auto topic_groups_file() const -> std::filesystem::path {
        return _cluster_opt._data_dir / "topic-groups";
    }

    /// A data node that formed (or joined) with one group count refuses to
    /// start with another: the groups would hold other topics than the
    /// routing sends them.
    void check_topic_groups() const {
        std::ifstream in(topic_groups_file());
        std::uint32_t formed = 0;
        if (in && (in >> formed) && formed != _groups.count()) {
            throw std::invalid_argument(
                "sns: this data node's cluster has " + std::to_string(formed) + " topic groups (" +
                topic_groups_file().string() +
                "); SNS_TOPIC_GROUPS=" + std::to_string(_groups.count()) +
                " would route topics to the wrong groups. The count is fixed when the cluster "
                "forms.");
        }
        if (!in && !_joining && sns::membership::holds_replica(_cluster_opt._data_dir) &&
            _groups.count() != 1) {
            // A replica from before the count was recorded is one group's.
            throw std::invalid_argument(
                "sns: this data node holds a one-group replica; SNS_TOPIC_GROUPS=" +
                std::to_string(_groups.count()) + " cannot change it");
        }
    }

    void save_topic_groups() const {
        std::ofstream out(topic_groups_file(), std::ios::trunc);
        out << _groups.count() << "\n";
        if (!out) {
            throw std::runtime_error("sns: cannot write " + topic_groups_file().string());
        }
    }

    /// Task 10, before anything opens: a released replica is discarded
    /// (and a data node then joins rather than re-forming the group from
    /// its stale membership); a replica still in the group stops a node
    /// that no longer runs the data role, since it would still count
    /// toward the group's quorum with nobody running it.
    auto settle_replica() -> std::optional<std::string> {
        namespace ms = sns::membership;
        const auto& dir = _cluster_opt._data_dir;
        const auto marker = ms::read_marker(dir);
        if (marker == ms::k_marker_released) {
            ms::discard_replica(dir);
            std::cout << "sns: discarded the released data replica in " << dir.string()
                      << std::endl;
        }
        const bool data = _opt.has(layers::role::data);
        if (!data && ms::holds_replica(dir)) {
            return "this node holds a data replica in " + (dir / "raft").string() +
                   ": move the data role off it first (" + std::string(ms::k_evacuate_path) +
                   " on a data node, then " + std::string(ms::k_release_path) +
                   " on this one), or remove the directory if the group no longer counts it";
        }
        // Once a node has left, it only ever rejoins: a founding voter with
        // an empty directory would otherwise form a second group.
        _joining = data && (!is_founding(_cluster_opt._self) || marker.has_value());
        return std::nullopt;
    }

    [[nodiscard]] auto is_founding(const kythira::host_node_id& id) const -> bool {
        const auto& f = _cluster_opt._founding;
        return f.empty() || std::find(f.begin(), f.end(), id) != f.end();
    }

    // ---- the data role's evacuation (task 10) ------------------------------

    /// The job: one step on the group when this node leads it, every
    /// 200 ms while a job is set.
    void start_moving() {
        const std::scoped_lock lock(_moving_mutex);
        if (_moving.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        _moving_thread = std::thread([this] { moving_loop(); });
    }

    void stop_moving() {
        {
            const std::scoped_lock lock(_moving_mutex);
            _moving.store(false, std::memory_order_release);
        }
        _moving_wake.notify_all();
        if (_moving_thread.joinable()) {
            _moving_thread.join();
        }
    }

    void moving_loop() {
        std::unique_lock lock(_moving_mutex);
        while (_moving.load(std::memory_order_acquire)) {
            lock.unlock();
            try {
                const auto pass = _evacuator->pass();
                if (!pass._led.empty()) {
                    const auto& g = pass._led.front();
                    const std::scoped_lock pl(_pass_mutex);
                    _last_action = kythira::to_string(g._action);
                    _last_error = g._error;
                }
            } catch (const std::exception& e) {
                const std::scoped_lock pl(_pass_mutex);
                _last_error = e.what();
            }
            lock.lock();
            _moving_wake.wait_for(lock, std::chrono::milliseconds(200),
                                  [this] { return !_moving.load(std::memory_order_acquire); });
        }
    }

    /// Passes a membership call on to every other data node, without
    /// fan-out, so whichever leads the group runs the job.
    void fan_out(std::string_view path, const std::string& body) {
        for (const auto& [id, url] : _cluster_opt._peer_endpoints) {
            if (id == _self) {
                continue;
            }
            const auto r = peer_post(url, path, body);
            if (!r || r->_status != 200) {
                std::cerr << "sns: membership call " << path << " not taken by " << url
                          << std::endl;
            }
        }
    }

    /// Whether this replica answers the other layers' reads: it holds a
    /// voter's seat in its group and was not released. A node waiting to
    /// join has no state to read, a learner is still catching up, and a
    /// released or removed replica stops at the index it left at: a
    /// delivery worker that read its cursors there would deliver the same
    /// records again on every pass, and one that read cursors from one
    /// replica and records from another could skip some.
    [[nodiscard]] auto serves_reads(std::uint32_t g) const -> bool {
        if (_released.load(std::memory_order_acquire) || g >= _group_ids.size()) {
            return false;
        }
        auto* n = _raft ? _raft->group_node(_group_ids[g]) : nullptr;
        if (n == nullptr) {
            return false;
        }
        const auto m = n->current_membership();
        return std::find(m.voters.begin(), m.voters.end(), _self) != m.voters.end();
    }

    /// The home group's membership as this replica sees it, and whether
    /// an evacuation is done: the evacuee is in no group's membership as
    /// this node sees them (each a replica's view of its group's committed
    /// configuration), reported by the home group's leader.
    [[nodiscard]] auto membership_status() const -> sns::membership::status {
        namespace ms = sns::membership;
        ms::status st;
        st.self = _self;
        if (auto* n = _raft && !_group_ids.empty()
                          ? _raft->group_node(_group_ids[sns::k_home_topic_group])
                          : nullptr) {
            const auto m = n->current_membership();
            st.voters = m.voters;
            st.learners = m.learners;
            st.leader = n->is_leader();
        }
        if (const auto j = _evacuator ? _evacuator->current() : std::nullopt) {
            st.job = ms::evacuation_request{.node = j->_evacuee,
                                            .targets = j->_targets,
                                            .replicas = j->_replicas,
                                            .fan_out = false};
            const auto in = [&](const std::vector<kythira::host_node_id>& v) {
                return std::find(v.begin(), v.end(), j->_evacuee) != v.end();
            };
            // With every group on every data node, the home leader sees
            // them all. Placed apart, each node answers for the groups it
            // holds, and the operator's tool asks every data node.
            const bool apart = partial_placement();
            bool everywhere = true;
            for (const auto gid : _group_ids) {
                auto* n = _raft ? _raft->group_node(gid) : nullptr;
                if (n == nullptr) {
                    everywhere = everywhere && apart;
                    continue;
                }
                const auto m = n->current_membership();
                everywhere = everywhere && !in(m.voters) && !in(m.learners);
            }
            st.groups_apart = apart;
            if (apart) {
                st.topic_groups = _groups.count();
                for (std::uint32_t g = 0; g < _group_ids.size(); ++g) {
                    if (_raft && _raft->group_node(_group_ids[g]) != nullptr) {
                        st.groups_held.push_back(g);
                    }
                }
            }
            st.done = apart ? (j->_evacuee == _self || everywhere) : (st.leader && everywhere);
        }
        const std::scoped_lock pl(_pass_mutex);
        st.action = _last_action;
        st.error = _last_error;
        return st;
    }

    [[nodiscard]] auto membership_handlers() -> sns::membership::handlers {
        namespace ms = sns::membership;
        const auto ok = [](std::string body) { return ms::answer{200, std::move(body)}; };
        ms::handlers h;
        h.evacuate = [this, ok](const ms::evacuation_request& r) {
            _evacuator->start({._evacuee = r.node, ._targets = r.targets, ._replicas = r.replicas});
            {
                const std::scoped_lock pl(_pass_mutex);
                _last_action.clear();
                _last_error.clear();
            }
            std::cout << "sns " << kythira::host_node_id_text(_self)
                      << ": evacuating the data replica of " << kythira::host_node_id_text(r.node)
                      << std::endl;
            start_moving();
            if (r.fan_out) {
                auto copy = r;
                copy.fan_out = false;
                fan_out(ms::k_evacuate_path, ms::to_json(copy));
            }
            return ok(ms::to_json(membership_status()));
        };
        h.status = [this, ok] { return ok(ms::to_json(membership_status())); };
        h.cancel = [this, ok](bool spread) {
            _evacuator->cancel();
            if (spread) {
                fan_out(ms::k_cancel_path, R"({"fan_out":false})");
            }
            return ok(ms::to_json(membership_status()));
        };
        h.store_move = [this](const kythira::replica_migration::store_move_request& r) {
            if (!start_store_move(r)) {
                return ms::answer{409, R"({"error":"a publish log move is running"})"};
            }
            return ms::answer{202, R"({"started":true})"};
        };
        h.store_status = [this, ok] {
            const std::scoped_lock lock(_store_mu);
            return ok(_store_move_status);
        };
        h.release = [this, ok] {
            if (groups_led() > 0) {
                return ms::answer{409, R"({"error":"this node leads a topic group; it is )"
                                       R"(still a member, so evacuate it first"})"};
            }
            ms::write_marker(_cluster_opt._data_dir, ms::k_marker_released);
            _released.store(true, std::memory_order_release);
            std::cout << "sns " << kythira::host_node_id_text(_self)
                      << ": data replica released; it is discarded at the next start" << std::endl;
            return ok(R"({"released":true})");
        };
        return h;
    }

    /// Where other nodes reach this node's listener: its entry in
    /// SNS_PEER_ENDPOINTS, or the listener's own address.
    [[nodiscard]] auto listener_url() const -> std::string {
        if (auto u = peer_url(_self)) {
            return std::move(*u);
        }
        return std::string(_opt._allow_plaintext ? "http" : "https") + "://" + _opt._listen_host +
               ":" + std::to_string(_server ? _server->port() : _opt._listen_port);
    }

    [[nodiscard]] auto peer_url(const kythira::host_node_id& id) const
        -> std::optional<std::string> {
        const auto it = _cluster_opt._peer_endpoints.find(id);
        if (it == _cluster_opt._peer_endpoints.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    /// Sends `command` to the leader's listener; what it committed, or
    /// nothing (the client retries).
    auto forward(const kythira::host_node_id& leader, const std::vector<std::byte>& command)
        -> std::optional<sns::forward::committed> {
        const auto url = peer_url(leader);
        if (!url) {
            return std::nullopt;
        }
        const std::string body(reinterpret_cast<const char*>(command.data()), command.size());
        const auto r = peer_post(*url, sns::forward::k_propose_path, body);
        if (!r || r->_status != 200) {
            return std::nullopt;
        }
        return sns::forward::decode_committed(r->_body);
    }

    /// One internal call to another node's listener, signed with the
    /// forwarding secret; nullopt when it could not be made.
    [[nodiscard]] auto peer_post(const std::string& url, std::string_view path,
                                 const std::string& body) const -> std::optional<sns::peer_answer> {
        if (_opt._forward_secret.empty() || !_peers) {
            return std::nullopt;
        }
        const auto signature =
            sns::forward::sign(_opt._forward_secret, sns::forward::signed_text(path, body),
                               std::chrono::system_clock::now());
        auto r = _peers->request("POST", url, std::string(path), body, "application/octet-stream",
                                 "kythira-sns", {{std::string(sns::forward::k_header), signature}});
        if (!r) {
            return std::nullopt;
        }
        return sns::peer_answer{._status = static_cast<unsigned>(r->first),
                                ._body = std::move(r->second)};
    }

    /// This replica's publish log volume on the segment node
    /// `SNS_SEGMENT_NODES` places it on (`initial_volume_assignments` over
    /// the voters, so every replica of the group has its own segment node).
    /// A segment node that is not up yet, or has not created the volume
    /// yet, is waited for; one that stays away fails the start.
    [[nodiscard]] auto open_volume_store(const kythira::volume_assignment& a) const
        -> std::unique_ptr<kythira::segment_store> {
        const auto self = kythira::host_node_id_text(_self);
        const auto node = kythira::segment_node_of(_opt._segment_nodes, a._segment_node);
        if (!node) {
            throw std::invalid_argument("sns: segment node " + a._segment_node +
                                        " is not in SNS_SEGMENT_NODES");
        }
        const auto url =
            std::string(_opt._allow_plaintext ? "http://" : "https://") + node->_endpoint;
        kythira::segment_volume_transport transport =
            [this, url](std::vector<std::byte> request) -> std::optional<std::vector<std::byte>> {
            const std::string body(reinterpret_cast<const char*>(request.data()), request.size());
            const auto r = peer_post(url, sns::forward::k_volume_path, body);
            if (!r || r->_status != 200) {
                return std::nullopt;
            }
            return sns::forward::detail::to_bytes(r->_body);
        };
        const auto deadline = std::chrono::steady_clock::now() + k_volume_wait;
        for (;;) {
            try {
                kythira::remote_segment_store::assign(transport, a._volume, a._epoch);
                std::cout << "sns " << self << ": publish log on volume " << a._volume << " epoch "
                          << a._epoch << " at segment node " << node->_id << " (" << node->_endpoint
                          << ")" << std::endl;
                return std::make_unique<kythira::remote_segment_store>(transport, a._volume,
                                                                       a._epoch);
            } catch (const kythira::record_segment_error& e) {
                if (std::chrono::steady_clock::now() >= deadline) {
                    throw kythira::record_segment_error("sns: segment node " + node->_id + " (" +
                                                        node->_endpoint + ") did not open volume " +
                                                        a._volume + ": " + e.what());
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
        }
    }

    [[nodiscard]] auto open_local_store() const -> std::unique_ptr<kythira::segment_store> {
        std::filesystem::create_directories(_cluster_opt._data_dir / "segments");
        kythira::record_segment_store_options so;
        so._data_dir = _cluster_opt._data_dir / "segments";
        so._max_segment_bytes = k_max_segment_body;
        return std::make_unique<kythira::record_segment_store>(so);
    }

    // ---- the in-place store move (task 10) ------------------------------

    /// Where the last move put this replica's publish log; nullopt before
    /// the first. `_segment_node` is `k_local_store` for this node's disk.
    [[nodiscard]] auto saved_store() const -> std::optional<kythira::volume_assignment> {
        std::ifstream in(sns::membership::store_record(_cluster_opt._data_dir));
        if (!in) {
            return std::nullopt;
        }
        const std::string text((std::istreambuf_iterator<char>(in)), {});
        auto a = kythira::decode_volume_assignment(text);
        if (!a || a->_replica != kythira::host_node_id_text(_self)) {
            return std::nullopt;
        }
        return a;
    }

    /// Writes `a` through a temporary file and a rename, so a crash leaves
    /// the old record or the new one.
    void save_store(const kythira::volume_assignment& a) const {
        const auto path = sns::membership::store_record(_cluster_opt._data_dir);
        auto tmp = path;
        tmp += ".tmp";
        {
            std::ofstream out(tmp, std::ios::trunc);
            out << kythira::encode_volume_assignment(a) << "\n";
            out.flush();
            if (!out) {
                throw std::runtime_error("sns: cannot write " + tmp.string());
            }
        }
        std::filesystem::rename(tmp, path);
    }

    /// Starts a move on its own thread; false while one runs.
    auto start_store_move(const kythira::replica_migration::store_move_request& r) -> bool {
        if (_store_moving.exchange(true, std::memory_order_acq_rel)) {
            return false;
        }
        if (_store_move_thread.joinable()) {
            _store_move_thread.join();
        }
        {
            const std::scoped_lock lock(_store_mu);
            _store_move_status = R"({"state":"running"})";
        }
        _store_move_thread = std::thread([this, r] {
            run_store_move(r);
            _store_moving.store(false, std::memory_order_release);
        });
        return true;
    }

    /// Copy, fence, switch (`movable_segment_store::move_to`). The record
    /// is saved under the fence, so a crash after the switch reopens the
    /// new store; the volume's higher epoch fences the old writer out.
    void run_store_move(const kythira::replica_migration::store_move_request& r) {
        using dest = kythira::replica_migration::store_move_request::destination;
        const auto self = kythira::host_node_id_text(_self);
        boost::json::object status;
        try {
            std::uint64_t epoch = 0;
            {
                const std::scoped_lock lock(_store_mu);
                epoch = _store_epoch;
            }
            kythira::volume_assignment next{._replica = self, ._epoch = epoch + 1};
            std::unique_ptr<kythira::segment_store> target;
            if (r._to == dest::local) {
                next._segment_node = std::string(k_local_store);
                next._volume = std::string(k_local_store);
                target = open_local_store();
            } else {
                next._segment_node = r._segment_node;
                if (next._segment_node.empty()) {
                    const auto placed = kythira::assignment_of(volume_assignments(), self);
                    if (!placed) {
                        throw std::invalid_argument("no segment node is placed for this node");
                    }
                    next._segment_node = placed->_segment_node;
                }
                next._volume = kythira::volume_id_for("sns", self);
                target = open_volume_store(next);
            }
            kythira::segment_store_move_options options;
            if (r._max_fence_bytes != 0) {
                options._max_fence_bytes = r._max_fence_bytes;
            }
            auto [report, old] = _movable->move_to(
                std::move(target), options,
                [&](kythira::segment_store&, kythira::segment_store&) { save_store(next); });
            {
                const std::scoped_lock lock(_store_mu);
                _store_epoch = next._epoch;
                _volume = r._to == dest::local ? std::nullopt : std::optional(next);
            }
            // Nothing reads the old copy any more.
            for (const auto& stream : old->streams()) {
                old->drop_stream(stream);
            }
            status["state"] = "done";
            status["to"] = next._segment_node;
            status["epoch"] = next._epoch;
            status["rounds"] = report._rounds;
            status["fence_retries"] = report._fence_retries;
            status["sealed_segments"] = report._sealed_segments;
            status["fence_bytes"] = report._fence_bytes;
            status["pause_us"] = report._pause.count();
            std::cout << "sns " << self << ": publish log moved to " << next._segment_node
                      << " at epoch " << next._epoch << ", pause " << report._pause.count() << " us"
                      << std::endl;
        } catch (const std::exception& e) {
            status["state"] = "refused";
            status["message"] = e.what();
            std::cerr << "sns " << self << ": publish log move refused: " << e.what() << std::endl;
        }
        const std::scoped_lock lock(_store_mu);
        _store_move_status = boost::json::serialize(status);
    }

    /// Where each data node's volume goes: the same answer on every node
    /// with the same settings. The founding voters (`SNS_DATA_VOTERS`) take
    /// one segment node each, as the group they form needs. A data node
    /// that joins later is placed among the other joiners, in rounds of as
    /// many as there are segment nodes in `KYTHIRA_NODE_PEERS` order, so
    /// the three that replace three founders land on three segment nodes
    /// rather than all on the first. Placing every peer at once would ask
    /// for one segment node per peer, which a cluster that lists the nodes
    /// of both ends of a move never has.
    [[nodiscard]] auto volume_assignments() const -> std::vector<kythira::volume_assignment> {
        auto founding = _cluster_opt._founding;
        if (founding.empty()) {
            // Not _self: the settings are checked before the host names it.
            founding.push_back(_cluster_opt._self);
        }
        std::vector<std::string> founders;
        for (const auto& v : founding) {
            founders.push_back(kythira::host_node_id_text(v));
        }
        auto out = kythira::initial_volume_assignments("sns", founders, _opt._segment_nodes);
        std::vector<std::string> round;
        const auto place_round = [&] {
            auto placed = kythira::initial_volume_assignments("sns", round, _opt._segment_nodes);
            out.insert(out.end(), placed.begin(), placed.end());
            round.clear();
        };
        for (const auto& v : _cluster_opt._voters) {
            if (is_founding(v)) {
                continue;
            }
            round.push_back(kythira::host_node_id_text(v));
            if (round.size() == _opt._segment_nodes.size()) {
                place_round();
            }
        }
        if (!round.empty()) {
            place_round();
        }
        return out;
    }

    /// The record segment store's fetch transport over the peers'
    /// listeners.
    [[nodiscard]] auto segment_transport() const -> kythira::segment_store::fetch_transport {
        return [this](const std::string& peer, const std::string& stream, std::uint64_t first_seq,
                      std::uint64_t length) -> std::optional<std::vector<std::byte>> {
            const auto body = sns::forward::encode_segment_request(
                {._stream = stream, ._first_seq = first_seq, ._length = length});
            const auto r = peer_post(peer, sns::forward::k_segment_path, body);
            if (!r || r->_status != 200) {
                return std::nullopt;
            }
            std::vector<std::byte> out(r->_body.size());
            std::memcpy(out.data(), r->_body.data(), r->_body.size());
            return out;
        };
    }
};

}  // namespace kythira::sns_node
