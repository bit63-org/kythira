// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Kinesis as a service module (.kiro/specs/service-colocation/ task 5): what
// kinesis_gateway_node's run() did between its Raft transport and its signal
// wait, behind service_module<Host>, so that kinesis_gateway_node (one
// module, its own CBOR Beast transport, ids and data directory exactly as
// before) and kythira_node (beside other modules, on the node's shared
// listener, in Kinesis's group space) run the same code.
//
// `Host` is a service_node::node_host: the module's multi_raft host takes
// the node's client and `server_for(space)`. Kinesis's groups are the
// initial tiling only (its shards split inside the stream state machine,
// never as Raft groups), so the groups are `space.to_host(1..n)`.
//
// It publishes `kinesis.put_records` (kinesis_in_process.hpp): the producer
// calls, for a co-located module such as DynamoDB's streaming destination.
//
// Data directory (KINESIS_DATA_DIR stand-alone, the node's data directory's
// kinesis/ in kythira_node):
//   raft/<group>/   each group's Raft log
//   segments/       the node's record segment store
//
// A node without the `data` role (kinesis-independent-layers task 7,
// KINESIS_ROLES=gateway,front_end) opens neither: it is in no Raft group,
// and serves the whole API, the Lease API and SubscribeToShard over
// remote_data_access, the data-layer API of the data nodes
// KINESIS_DATA_NODES names (kinesis_data_api.hpp).
//
// A node without the `front_end` role (task 8, KINESIS_ROLES=gateway)
// keeps only the public half: it frames, decodes and verifies each request
// and hands the authenticated call to a front end in KINESIS_FRONT_ENDS,
// chosen by affinity (kinesis_authenticated_call.hpp). Every node with the
// `front_end` role serves that front-end API on its listener, co-located
// nodes included, so gateways can be started in front of an existing
// cluster and removed again. A node without the `gateway` role refuses
// client calls with LayerNotServed and serves only the internal routes.

#include "config.hpp"
#include "kinesis_layer_capacity.hpp"
#include "kinesis_membership_group.hpp"
#include "migration_admin.hpp"
#ifdef KYTHIRA_KINESIS_GATEWAY_IAM
#include "iam_auth.hpp"
#endif
#include "tier.hpp"

#include <kythira/kinesis/kinesis_actions.hpp>
#include <kythira/kinesis/kinesis_authenticated_call.hpp>
#include <kythira/kinesis/kinesis_compat_profile.hpp>
#include <kythira/kinesis/kinesis_data_access.hpp>
#include <kythira/kinesis/kinesis_data_api.hpp>
#include <kythira/kinesis/kinesis_disk_guard.hpp>
#include <kythira/kinesis/kinesis_front_end.hpp>
#include <kythira/kinesis/kinesis_gateway.hpp>
#include <kythira/kinesis/kinesis_in_process.hpp>
#include <kythira/kinesis/kinesis_iterators.hpp>
#include <kythira/kinesis/kinesis_kms.hpp>
#include <kythira/kinesis/kinesis_kms_aws.hpp>
#include <kythira/kinesis/kinesis_kms_kythira.hpp>
#include <kythira/kinesis/kinesis_kms_pkcs11.hpp>
#include <kythira/kinesis/kinesis_layer_rules.hpp>
#include <kythira/kinesis/kinesis_lease_api.hpp>
#include <kythira/kinesis/kinesis_channel_delivery.hpp>
#include <kythira/kinesis/kinesis_maintenance.hpp>
#include <kythira/kinesis/kinesis_migration.hpp>
#include <kythira/kinesis/kinesis_on_demand.hpp>
#include <kythira/kinesis/kinesis_peer_client.hpp>
#include <kythira/kinesis/kinesis_raft_cluster.hpp>
#include <kythira/kinesis/kinesis_service.hpp>
#include <kythira/kinesis/kinesis_static_keys.hpp>
#include <kythira/kinesis/kinesis_stream_state_machine.hpp>
#include <kythira/kinesis/kinesis_tiering.hpp>
#include <kythira/kinesis/kinesis_request_id.hpp>
#include <kythira/kinesis/kinesis_volume_keeper.hpp>

#include <raft/raft_log_kms.hpp>
#include <raft/beast_https_server.hpp>
#include <raft/binary_file_persistence.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/json_serializer.hpp>
#include <raft/kms_https_client.hpp>
#include <raft/layer_load_meter.hpp>
#include <raft/layer_revocation.hpp>
#ifdef KYTHIRA_KINESIS_OTLP
#include <raft/otlp_traces.hpp>
#endif
#include <raft/metrics.hpp>
#include <raft/module_interfaces.hpp>
#include <raft/module_registry.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/node_core.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/persistence.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/remote_segment_store.hpp>
#include <raft/replica_evacuation.hpp>
#include <raft/segment_store_move.hpp>
#include <raft/segment_volume_placement.hpp>
#include <raft/segment_volume_service.hpp>
#include <raft/service_module.hpp>
#include <raft/static_key_authorizer.hpp>
#include <raft/static_or_iam_authorizer.hpp>
#include <raft/tls_material_source.hpp>
#include <raft/txn_state_machine.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

namespace kythira::kinesis_node {

/// The routing key a command names, so the host's cross-shard admission
/// check runs on every proposal and the transaction layer knows which keys
/// an entry touches.
struct stream_partitioner {
    [[nodiscard]] auto key_of(const std::vector<std::byte>& command) const -> std::string {
        return kinesis::command_key(kinesis::decode_command(command));
    }
};

/// Kinesis's multi_raft types on a node whose transport is `Host`'s.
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
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using network_client_type =
        kythira::transport_client_handle<typename Host::client_type, node_id_type>;
    using network_server_type = typename Host::view_type;

    using persistence_engine_type =
        kythira::binary_file_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    /// Wrapped for tier-1 transactions, which resharding commits through
    /// (task 11): the wrapper locks keys a transaction holds and passes
    /// every other entry to the stream state machine.
    using state_machine_type =
        kythira::transactional_state_machine<kinesis::stream_state_machine<log_index_type>,
                                             std::string, stream_partitioner>;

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

inline auto read_file(const std::string& path, std::string_view what) -> std::string {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("kinesis_gateway_node: cannot read " + std::string(what) + " " +
                                 path);
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

template<typename Host> class kinesis_module final : public service_node::service_module<Host> {
public:
    using types = module_host_types<Host>;
    using raft_host = kythira::multi_raft<types, std::string, std::uint64_t>;
    using raft_config = kythira::multi_raft_config<types, std::string, std::uint64_t>;
    using descriptor_type =
        kythira::shard_descriptor<std::uint64_t, std::string, kythira::host_node_id>;
    using cluster_type = kinesis::raft_stream_cluster<raft_host>;
    using authorizer_type = aws_auth::static_or_iam_authorizer;
    using front_end_type = kinesis::front_end<authorizer_type>;
    using gateway_type = kinesis::gateway<front_end_type>;
    using producer_type = kinesis::in_process_producer<front_end_type>;

    /// @param standalone kinesis_gateway_node's module: its own variables
    ///        for the node-wide settings and the data directory itself.
    ///        Otherwise kythira_node's: the node's settings fill in what the
    ///        module's variables leave unset (composite_env), and the data
    ///        directory is the node's kinesis/.
    explicit kinesis_module(bool standalone) : _standalone(standalone) {}

    kinesis_module(const kinesis_module&) = delete;
    auto operator=(const kinesis_module&) -> kinesis_module& = delete;
    kinesis_module(kinesis_module&&) = delete;
    auto operator=(kinesis_module&&) -> kinesis_module& = delete;
    ~kinesis_module() override { stop(); }

    [[nodiscard]] auto name() const -> std::string_view override { return "kinesis"; }
    [[nodiscard]] auto number() const -> std::uint8_t override {
        return service_node::module_numbers::kinesis;
    }
    [[nodiscard]] auto env_prefix() const -> std::string_view override { return "KINESIS_"; }
    /// IAM's evaluator, and the virtual HSM for `KINESIS_KMS=pkcs11`, when
    /// co-located, answer before this module serves.
    [[nodiscard]] auto starts_after() const -> std::vector<std::string> override {
        return {"iam", "hsm", "kms"};
    }
    [[nodiscard]] auto data_subdir() const -> std::string override {
        return _standalone ? std::string() : std::string("kinesis");
    }

    /// Everything that can be wrong with the configuration fails here,
    /// before a port is bound: the variables, the key file, a key IAM also
    /// has, the compatibility profile.
    [[nodiscard]] auto configure(const service_node::env_lookup& env)
        -> std::optional<std::string> override {
        try {
            _opt = from_env(
                _standalone ? env : composite_env(service_node::module_tuning(env, "KINESIS_")));
            // Kythira's KMS is the default key provider wherever it runs in
            // the same node (kms-compatible-api Requirement 11.1).
            const bool kms_here = !_standalone && service_node::co_located(env, "kms");
            if (!_opt._kms_set && kms_here) {
                _opt._kms = "kythira";
            }
            if (uses_kms("kythira") && _opt._kms_endpoint.empty() && !kms_here) {
                return std::string(
                    "KINESIS_KMS=kythira needs the KMS module in this node or "
                    "KINESIS_KMS_ENDPOINT naming one on another cluster");
            }
            _logger.emplace(_opt._log_level);
            // IAM (KINESIS_AUTH=iam or both): the co-located IAM module's
            // evaluator when kythira_node runs one, taken at start;
            // otherwise the embedded replica, which outlives the gateway.
            std::optional<aws_auth::iam_hooks> hooks;
            _iam_in_process = !_standalone && _opt._auth != aws_auth::auth_mode::static_keys &&
                              service_node::co_located(env, "iam");
            if (_opt._auth != aws_auth::auth_mode::static_keys && !_iam_in_process) {
#ifdef KYTHIRA_KINESIS_GATEWAY_IAM
                _iam = start_iam_auth_from_env();
                hooks = _iam->hooks();
#else
                return std::string(
                    "KINESIS_AUTH=iam or both needs a build with CONFIG_KINESIS_GATEWAY_IAM");
#endif
            }
            _authorizer = std::make_unique<authorizer_type>(
                _opt._static_keys_file.empty()
                    ? std::vector<aws_auth::static_key>{}
                    : kinesis::parse_static_keys(
                          read_file(_opt._static_keys_file, "KINESIS_STATIC_KEYS_FILE")),
                _opt._partition);
            _authorizer->register_service(kinesis::kinesis_static_roles());
            // The Lease API authorizes on the DynamoDB actions KCL needs on
            // AWS.
            _authorizer->register_service(kinesis::lease_static_roles());
            // CreateChannel's iam:PassRole on the service execution role
            // (task 19): admin keys only.
            _authorizer->register_service(kinesis::channel_role_static_roles());
            if (!_iam_in_process) {
                _authorizer->set_mode(_opt._auth, std::move(hooks));
                if (auto clash = key_clash()) {
                    return clash;
                }
            }
            auto profile = kinesis::cluster_profile(_opt._compat);
            if (!profile) {
                return std::string("KINESIS_COMPAT refused");
            }
            _profile = *profile;
            if (auto refused = check_held_replicas()) {
                return refused;
            }
            if (auto refused = load_layer_identity()) {
                return refused;
            }
        } catch (const std::exception& e) {
            return std::string(e.what());
        }
        return std::nullopt;
    }

    void register_groups(Host& host, const service_node::group_space& space) override {
        _peers = std::make_unique<kinesis::peer_client>(kinesis::peer_client_config{
            ._tls = !_opt._allow_plaintext,
            ._ca_path = _opt._peer_ca_path,
            ._cert_path = layer_cert_path(),
            ._key_path = layer_key_path(),
            ._timeout = _opt._command_timeout,
            ._user_agent = std::string(kinesis::k_peer_user_agent),
        });
        // The segment layer (kinesis-independent-layers task 10): a node
        // listed in KINESIS_SEGMENT_NODES holds the volumes placed on it,
        // and a segment node holds nothing else.
        open_volumes();
        if (is_segment_node(_opt._roles)) {
            return;
        }
        if (is_gateway_node(_opt._roles)) {
            build_gateway_node();
            return;
        }
        if (is_front_end_node(_opt._roles)) {
            build_front_end_node();
            return;
        }
        std::filesystem::create_directories(_opt._data_dir / "raft");
        _raft_client = [&host](const kythira::host_node_id& id, const std::string& url) {
            host.client().add_peer(id, url);
        };
        {
            const std::scoped_lock lock(_gateways_mu);
            _gateways = _opt._peer_gateways;
        }
        load_learned_peers();
        open_store();
        for (const auto& [id, gw] : _opt._peer_gateways) {
            if (id != _opt._node_id) {
                _other_gateways.push_back(gw);
            }
        }
        _transport = kinesis::make_segment_transport(*_peers, _opt._forward_secret);
        // Tiering (task 10): sealed segments past KINESIS_TIER_AFTER_HOURS go
        // to the object store, and a read that needs one fetches it back.
        if (!_opt._tier_bucket.empty()) {
            _tier_owner = make_object_tier(_opt);
        }
        _tier = _tier_owner ? _tier_owner->store() : kinesis::tier_store{};
        // Restore cannot finish without the active segment a snapshot names:
        // try every peer, then the tier, and fail the restore (Raft retries
        // it) when none has it.
        _fetch = [this](const kythira::record_segment_descriptor& d) {
            if (_store->fetch_segment(d, _other_gateways, _transport)) {
                return;
            }
            if (d._sealed && kinesis::fetch_from_tier(*_store, _tier, d)) {
                _fetched.note(d._stream, d._first_seq, wall_ms());
                return;
            }
            throw kythira::record_segment_error("kinesis: no peer or tier served segment " +
                                                d._stream + " at " + std::to_string(d._first_seq));
        };

        _voters = _opt._voters;
        // A data node outside the founding voters joins (task 13): it
        // creates no group, and takes replicas only as an evacuation adds
        // it, learning each descriptor from its peers.
        // A founding voter whose replicas were deleted after it left
        // (left_marker) joins as well.
        std::error_code left_ec;
        _joining = std::find(_voters.begin(), _voters.end(), _opt._node_id) == _voters.end() ||
                   std::filesystem::exists(kinesis::left_marker(_opt._data_dir), left_ec);
        _raft = std::make_unique<raft_host>(make_raft_config(host, space));
        // A voter of the layer membership group (task 11) holds its replica
        // on a host of its own, on the space's last group id.
        if (membership_voter()) {
            const auto id = membership_group_id(space);
            _member_group = make_membership_group<Host>(_opt, host, id, host.mux().view(id, id));
#ifdef KYTHIRA_KINESIS_LAYER_CAPACITY
            _capacity_runner = make_layer_capacity_runner(_opt, *_member_group);
#endif
        }

        // Initial tiling: cuts sorted and deduplicated, one group per range.
        auto cuts = _opt._shard_cuts;
        std::sort(cuts.begin(), cuts.end());
        cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());
        std::optional<std::string> start;
        std::uint64_t group = 1;
        for (std::size_t i = 0; !_joining && i <= cuts.size(); ++i) {
            std::optional<std::string> end =
                i < cuts.size() ? std::optional<std::string>{cuts[i]} : std::nullopt;
            _raft->create_group(descriptor_type{
                ._group_id = space.to_host(group++),
                ._range = kythira::shard_range<std::string>{._start = start, ._end = end},
                ._epoch = kythira::shard_epoch{},
                ._voters = _voters});
            start = end;
        }
        _groups = _joining ? 0 : cuts.size() + 1;

        build_service();
    }

    void publish(service_node::module_registry& registry) override {
        if (_producer) {
            registry.publish<service_node::aws_json_endpoint>(
                std::string(service_node::interface_names::kinesis_put_records), _producer);
        }
    }

    void start(service_node::module_registry& registry) override {
        if (is_segment_node(_opt._roles)) {
            start_segment_node();
            return;
        }
        if (_iam_in_process) {
            // IAM starts first (starts_after), so its evaluator answers
            // before this module serves a request.
            auto iam = registry.lookup<service_node::iam_evaluator>(
                std::string(service_node::interface_names::iam_evaluator));
            if (!iam) {
                throw std::invalid_argument(
                    "KINESIS_AUTH=iam or both: the IAM module publishes no evaluator");
            }
            iam->add_actions(kinesis::kinesis_actions());
            // The Lease API's DynamoDB actions, as on AWS's lease table.
            iam->add_actions(kinesis::lease_actions());
            _authorizer->set_mode(_opt._auth, iam->hooks());
            if (auto clash = key_clash()) {
                throw std::invalid_argument(*clash);
            }
            _iam_evaluator = std::move(iam);
        }
        if (uses_kms("kythira") && _opt._kms_endpoint.empty()) {
            // The KMS starts first (starts_after) and publishes its client.
            _kms_client = registry.lookup<service_node::kms_endpoint>(
                std::string(service_node::interface_names::kms_client));
            if (!_kms_client) {
                // Only a KMS front end publishes one (.kiro/specs/
                // kms-independent-layers/ Requirement 8.1).
                throw std::invalid_argument(
                    "KINESIS_KMS=kythira: the co-located KMS module publishes no client (it "
                    "runs no front end; see KYTHIRA_KMS_ROLES): give it the front_end role or "
                    "set KINESIS_KMS_ENDPOINT to a KMS front end or gateway");
            }
        }
        if (uses_kms("pkcs11") && !_kms_token.module_path) {
            // The HSM starts first (starts_after); a stand-alone node, or
            // one without the HSM module, names a module-path instead.
            _hsm_pkcs11 = registry.lookup<service_node::pkcs11_provider>(
                std::string(service_node::interface_names::hsm_pkcs11));
            if (!_hsm_pkcs11) {
                throw std::invalid_argument(
                    "KINESIS_KMS=pkcs11: KINESIS_KMS_PKCS11_URI names no module-path and no "
                    "virtual HSM is co-located");
            }
        }
        start_tracing();
        if (_raft) {
            _raft->start();
        }
        if (_member_group) {
            _member_group->start();
            _member_hooks._propose = [this](std::vector<std::byte> c) {
                return _member_group->propose(std::move(c));
            };
            _member_hooks._read = [this] { return _member_group->read(); };
            _gateway->set_membership_replica(&_member_hooks);
        }

        https::server_config hc;
        hc.bind_address = _opt._listen_host;
        hc.port = _opt._listen_port;
        hc.tls_cert_path = _opt._tls_cert_path;
        hc.tls_key_path = _opt._tls_key_path;
        hc.insecure_plaintext = _opt._allow_plaintext;
        hc.client_ca_path = layer_client_ca_path();
        hc.max_body_bytes = _opt._max_body_bytes;
        hc.max_connections = _opt._max_connections;
        hc.tls_source = listener_tls_source();
        // AWS SDKs subscribe to shards over HTTP/2 (task 13).
        hc.http2 = true;
        _server = std::make_unique<https::server>(
            hc,
            [this](const https::request& req, const https::request_context& ctx) {
                return _gateway->handle(req, ctx);
            },
            [this](bool warning, std::string_view message) {
                _logger->log(warning ? kythira::log_level::warning : kythira::log_level::info,
                             "kinesis gateway: " + std::string(message), {});
            });
        // SubscribeToShard answers with an event stream (task 13).
        _server->set_stream_handler(
            [this](const https::request& req, const https::request_context& ctx) {
                return _gateway->stream(req, ctx);
            });
        _server->start();
        start_membership();
        if (!_raft) {
            // A front end or a gateway without data: no data-layer routes to
            // serve (it holds no replica and no segments), no Raft to drive,
            // no shard it leads to maintain. A front end serves the
            // front-end API on this listener.
            start_route_warmer();
            _started = true;
            std::cout << "kinesis_gateway_node " << kythira::host_node_id_text(_opt._node_id)
                      << " ready: "
                      << (is_gateway_node(_opt._roles)
                              ? "gateway without front end, front_ends=" +
                                    std::to_string(_opt._front_ends.size())
                              : "front end without data, data_nodes=" +
                                    std::to_string(_opt._data_nodes.size()))
                      << " roles=" << _opt._roles.to_string() << " kinesis=" << _server->port()
                      << (_opt._allow_plaintext ? " (http)" : " (https)") << std::endl;
            return;
        }
        if (_opt._internal_port != 0) {
            // KINESIS_INTERNAL_LISTEN: the routes between nodes on a listener
            // of their own (independent layers task 6).
            https::server_config ic = hc;
            ic.bind_address = _opt._internal_host;
            ic.port = _opt._internal_port;
            ic.http2 = false;
            _internal_server = std::make_unique<https::server>(
                ic,
                [this](const https::request& req, const https::request_context& ctx) {
                    return _gateway->handle_internal(req, ctx);
                },
                [this](bool warning, std::string_view message) {
                    _logger->log(warning ? kythira::log_level::warning : kythira::log_level::info,
                                 "kinesis internal listener: " + std::string(message), {});
                });
            _internal_server->start();
        }

        _driving = true;
        _driver = std::thread([this] {
            auto next_shed = std::chrono::steady_clock::now();
            while (_driving.load(std::memory_order_acquire)) {
                (void)_raft->tick();
                if (_member_group) {
                    _member_group->tick();
                }
                // Once a second, not on the maintenance interval (a minute
                // by default): a leader whose volume is gone fails every
                // write until it hands leadership over.
                if (const auto now = std::chrono::steady_clock::now(); now >= next_shed) {
                    next_shed = now + k_shed_interval;
                    shed_leadership();
                }
                std::this_thread::sleep_for(_opt._tick_interval);
            }
        });

        // Retention and tiering: each node runs the pass; only a shard's
        // leader seals, trims and tiers it.
        // Segment volume assignments (task 10): the catalog leader seeds
        // and replaces them; every node watches its own.
        if (!_opt._segment_nodes.empty()) {
            _keeper = std::make_unique<kinesis::volume_keeper<cluster_type>>(
                *_cluster, kinesis::volume_keeper_config{
                               ._service = "kinesis",
                               ._self = kythira::host_node_id_text(_opt._node_id),
                               ._replicas = volume_replicas(),
                               ._nodes = _opt._segment_nodes,
                               ._replace_after_ms = _opt._volume_replace_after.count(),
                               ._probe = [this](const kythira::segment_node_info& n) {
                                   return kythira::remote_segment_store::probe_space(
                                       kinesis::make_volume_transport(*_peers, _opt._forward_secret,
                                                                      n._endpoint));
                               }});
        }
        _maintenance = std::make_unique<kinesis::stream_maintenance<cluster_type>>(
            *_cluster, *_store, _tier, _fetched,
            kinesis::maintenance_config{._tier_after_ms = _opt._tier_after_ms,
                                        ._keep_fetched_ms = std::int64_t{10} * 60 * 1000});
        // On-demand streams (task 12): each node splits the hot shards it
        // leads.
        _on_demand =
            std::make_unique<kinesis::on_demand_controller<cluster_type>>(*_cluster, *_service);
        // Channels (task 19): each node delivers the shards it leads.
        if (_opt._channel_delivery) {
            _channel_destinations = make_channel_destinations(_opt);
            if (!_channel_destinations) {
                log_info(
                    "kinesis channels: this build has no S3 client (the AWS SDK's s3 "
                    "component); channels are not delivered from this node");
            }
        }
        kinesis::channel_delivery_config channels;
        channels._max_delay_ms = _opt._channel_max_delay_ms;
        // Encrypted channels (Requirement 18.4): the provider streams are
        // encrypted at rest with, or SSE-KMS in the bucket.
        channels._encryption = _opt._channel_sse_kms ? kinesis::channel_encryption::sse_kms
                                                     : kinesis::channel_encryption::envelope;
        channels._kms = _channel_kms;
        if (_channel_destinations) {
            channels._destination = [d = _channel_destinations.get()](
                                        const std::string& b, const kinesis::channel_access& a) {
                return d->bucket(b, a);
            };
            channels._tables = [d = _channel_destinations.get()](const std::string& arn,
                                                                 const kinesis::channel_access& a) {
                return d->tables(arn, a);
            };
        }
        _channels = std::make_unique<
            kinesis::channel_delivery<cluster_type, kinesis::kinesis_service<cluster_type>>>(
            *_cluster, *_service, std::move(channels));
        _maintaining = true;
        _maintainer = std::thread([this] { maintain(); });
        _started = true;

        std::cout << "kinesis_gateway_node " << kythira::host_node_id_text(_opt._node_id)
                  << " ready: raft=" << _opt._raft_port << " kinesis=" << _server->port()
                  << (_opt._allow_plaintext ? " (http)" : " (https)") << " groups=" << _groups
                  << " voters=" << _voters.size() << std::endl;
    }

    /// No request in flight, in-process or over the listener, once the host
    /// stops.
    void drain() override {
        // A gateway drains before it stops (Requirement 4.7): it stops
        // accepting connections, lets calls in flight finish up to
        // KINESIS_DRAIN_TIMEOUT_MS, and ends event streams with the
        // retryable error; a front end refuses new calls as not executed
        // so gateways take them elsewhere.
        if (_gateway && _server && !_drained.exchange(true)) {
            _gateway->begin_drain();
            if (_fe_server) {
                _fe_server->drain();
            }
            if (!_gateway->await_idle(_opt._drain_timeout)) {
                log_info("kinesis gateway: drain bound passed with " +
                         std::to_string(_gateway->in_flight()) + " call(s) in flight");
            }
        }
        stop_membership();
        if (_producer) {
            _producer->close();
        }
        _maintaining.store(false, std::memory_order_release);
        if (_maintainer.joinable()) {
            _maintainer.join();
        }
        {
            const std::scoped_lock lock(_warm_mu);
            _warming = false;
        }
        _warm_cv.notify_all();
        if (_warmer.joinable()) {
            _warmer.join();
        }
        if (_server) {
            _server->stop();
        }
        if (_internal_server) {
            _internal_server->stop();
        }
    }

    /// No tick once the host is gone.
    void stop() override {
        drain();
        _driving.store(false, std::memory_order_release);
        if (_driver.joinable()) {
            _driver.join();
        }
        if (_move_thread.joinable()) {
            _move_thread.join();
        }
        if (_migration) {
            _migration->stop();
        }
        if (_member_group) {
            _member_group->stop();
        }
        if (_raft) {
            _raft->stop();
        }
        if (_tracing) {
            // The exporter sends what is queued as the last copy goes.
            kythira::tracing::set_span_sink({});
            _tracing = false;
        }
        _started = false;
        // Everything that refers to the host goes before it.
        _channels.reset();
        _channel_destinations.reset();
        _on_demand.reset();
        _migration.reset();
        _maintenance.reset();
        _keeper.reset();
        _server.reset();
        _internal_server.reset();
        _volumes.reset();
        _leases.reset();
        _remote_leases.reset();
        _gateway.reset();
        _fe_server.reset();
        _remote_fe.reset();
        _fe_peers.reset();
        _local_data.reset();
        _service.reset();
        _remote_service.reset();
        _remote_data.reset();
        _front_end.reset();
        _cluster.reset();
        _raft.reset();
    }

    [[nodiscard]] auto health() const -> service_node::module_health override {
        // kythira_node's /healthz names each module's roles
        // (kinesis-independent-layers Requirement 2.6), healthy or not.
        auto out = health_state();
        out.roles = _opt._roles.to_string();
        return out;
    }

    [[nodiscard]] auto metrics() const -> std::vector<service_node::module_metric> override {
        if (!_started) {
            return {};
        }
        std::vector<service_node::module_metric> out;
        // Proposals this node did not submit or forward because their
        // deadline had passed (`proposal_timing`).
        if (_cluster) {
            out.push_back(
                {"proposals_expired", static_cast<double>(_cluster->expired_count()), {}});
        }
        if (_raft) {
            out.push_back({"groups", static_cast<double>(_groups), {}});
            out.push_back({"voters", static_cast<double>(_voters.size()), {}});
            out.push_back({"raft_term_sum", service_node::raft_term_sum(*_raft), {}});
        }
        if (_volumes) {
            out.push_back({"segment_volumes", static_cast<double>(_volumes->volumes().size()), {}});
        }
        // A data node: the data-layer API calls it served, by kind and
        // status (Requirement 14.1).
        {
            const std::scoped_lock lock(_data_api_mu);
            for (const auto& [k, n] : _data_api_calls) {
                out.push_back({"data_api_served",
                               static_cast<double>(n),
                               {{"kind", k.first}, {"status", std::to_string(k.second)}}});
            }
        }
        // A front end without data: how its data-layer calls fare.
        if (_remote_data) {
            const auto st = _remote_data->stats();
            out.push_back({"data_api_calls", static_cast<double>(st._calls), {}});
            out.push_back({"data_api_not_leader", static_cast<double>(st._not_leader), {}});
            out.push_back({"data_api_stale_route", static_cast<double>(st._stale_route), {}});
            out.push_back({"data_api_unreachable", static_cast<double>(st._unreachable), {}});
            out.push_back({"data_api_expired", static_cast<double>(st._expired), {}});
        }
        // Task 8: how the handoff between gateways and front ends fares.
        if (_remote_fe) {
            auto& st = _remote_fe->stats();
            out.push_back({"front_end_calls", static_cast<double>(st._calls.load()), {}});
            out.push_back({"front_end_failovers", static_cast<double>(st._failovers.load()), {}});
            out.push_back({"front_end_unplaced", static_cast<double>(st._unplaced.load()), {}});
            out.push_back({"front_end_unanswered", static_cast<double>(st._unanswered.load()), {}});
            for (const auto& [address, n] : _remote_fe->answered_by_front_end()) {
                out.push_back(
                    {"front_end_answered", static_cast<double>(n), {{"front_end", address}}});
            }
        }
        // A data node: its segment barriers, the wait on the segment
        // layer when its segments live on a segment node.
        if (_raft) {
            const auto& b = kythira::kinesis::barrier_timing();
            out.push_back({"segment_barriers", static_cast<double>(b._count.load()), {}});
            out.push_back(
                {"segment_barrier_seconds", static_cast<double>(b._nanos.load()) / 1e9, {}});
            out.push_back({"segment_barrier_max_seconds",
                           static_cast<double>(b._max_nanos.load()) / 1e9,
                           {}});
        }
        if (_fe_server) {
            const auto& st = _fe_server->stats();
            out.push_back({"authenticated_calls", static_cast<double>(st._calls.load()), {}});
            out.push_back({"authenticated_refused", static_cast<double>(st._refused.load()), {}});
            out.push_back({"event_sessions", static_cast<double>(_fe_server->sessions()), {}});
        }
        // One series per role this node runs (kinesis-independent-layers
        // Requirement 2.6), so a dashboard can count each layer.
        for (const auto r : kythira::layers::every_role) {
            if (_opt._roles.has(r)) {
                out.push_back(
                    {"role", 1.0, {{"role", std::string(kythira::layers::role_name(r))}}});
            }
        }
        return out;
    }

    /// The API's port once started (tests pass port 0).
    [[nodiscard]] auto api_port() const -> std::uint16_t { return _server ? _server->port() : 0; }

private:
    /// The record segment store: the node's own directory, or with
    /// `KINESIS_ROLES` lacking `segments`, its volume on the segment node
    /// KINESIS_SEGMENT_NODES places it on. A segment node that is not up
    /// yet, or has not assigned the volume yet, is waited for; one that
    /// stays away fails the start.
    void open_store() {
        const auto self = kythira::host_node_id_text(_opt._node_id);
        // The catalog's word, as this node last saw it, wins over the
        // settings: after a replacement the volume is somewhere the settings
        // do not say, and after a store move (task 13) the segments may be
        // local on a node without `segments` or on a volume on one with it.
        auto assignment = saved_assignment(self);
        const bool local = assignment ? assignment->_segment_node == kinesis::k_local_store
                                      : _opt._roles.has(kythira::layers::role::segments);
        std::unique_ptr<kythira::segment_store> inner;
        if (local) {
            inner = open_local_store();
            const std::scoped_lock lock(_store_mu);
            _opened = assignment;
        } else {
            if (!assignment) {
                assignment = kythira::assignment_of(volume_assignments(_opt), self);
            }
            if (!assignment) {
                throw std::invalid_argument("kinesis: no segment volume is placed for node " +
                                            self);
            }
            inner = open_volume_store(*assignment, k_volume_wait);
        }
        // Every store call goes through the movable store, so an in-place
        // move can swap what is underneath (task 13).
        auto movable = std::make_unique<kythira::movable_segment_store>(std::move(inner));
        _movable = movable.get();
        _store = std::move(movable);
    }

    [[nodiscard]] auto open_local_store() const -> std::unique_ptr<kythira::segment_store> {
        std::filesystem::create_directories(_opt._data_dir / "segments");
        kythira::record_segment_store_options so;
        so._data_dir = _opt._data_dir / "segments";
        return std::make_unique<kythira::record_segment_store>(so);
    }

    /// Opens `assignment`'s volume, waiting up to `wait` for its segment
    /// node (one that is not up yet, or has not assigned the volume yet).
    /// Without `watched` it is the volume this node watches from the
    /// start; a store move passes a flag it raises when it switches to the
    /// volume, so its target is watched from then on.
    auto open_volume_store(const kythira::volume_assignment& assignment,
                           std::chrono::milliseconds wait,
                           std::shared_ptr<std::atomic<bool>> watched = nullptr)
        -> std::unique_ptr<kythira::remote_segment_store> {
        const bool watch = watched == nullptr;
        if (watch) {
            watched = std::make_shared<std::atomic<bool>>(true);
        }
        const auto node = kythira::segment_node_of(_opt._segment_nodes, assignment._segment_node);
        if (!node) {
            throw std::invalid_argument("kinesis: segment node " + assignment._segment_node +
                                        " is not in KINESIS_SEGMENT_NODES");
        }
        auto inner = kinesis::make_volume_transport(*_peers, _opt._forward_secret, node->_endpoint);
        kythira::segment_volume_transport transport =
            [this, watched, inner = std::move(inner)](std::vector<std::byte> request) {
                auto r = inner(std::move(request));
                // Only the watched volume speaks for this replica: a move's
                // target before the switch, or the volume a move left, says
                // nothing about the one in use. A silence of the watched one
                // is what marks the node unhealthy and sheds its leadership.
                if (watched->load(std::memory_order_acquire)) {
                    _volume_reachable.store(r.has_value(), std::memory_order_release);
                }
                return r;
            };
        const auto deadline = std::chrono::steady_clock::now() + wait;
        std::unique_ptr<kythira::remote_segment_store> remote;
        for (;;) {
            try {
                // A segment node that never held this volume (a replacement
                // or a store move put it there) creates it at the catalog's
                // epoch.
                kythira::remote_segment_store::assign(transport, assignment._volume,
                                                      assignment._epoch);
                remote = std::make_unique<kythira::remote_segment_store>(
                    transport, assignment._volume, assignment._epoch);
                break;
            } catch (const kythira::record_segment_error& e) {
                if (std::chrono::steady_clock::now() >= deadline) {
                    throw kythira::record_segment_error(
                        "kinesis: segment node " + node->_id + " (" + node->_endpoint +
                        ") did not open volume " + assignment._volume + ": " + e.what());
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            }
        }
        if (watch) {
            const std::scoped_lock lock(_store_mu);
            _remote = remote.get();
            _volume_node = node->_id;
            _opened = assignment;
            _watched = std::move(watched);
        }
        log_info("kinesis: record segments on volume " + assignment._volume + " epoch " +
                 std::to_string(assignment._epoch) + " at segment node " + node->_id + " (" +
                 node->_endpoint + ")");
        return remote;
    }

    /// The volumes KINESIS_SEGMENT_NODES places on this node, when it is
    /// one of them and runs `segments`. Re-assigning at the same epoch on
    /// restart keeps each volume's files.
    void open_volumes() {
        const auto self = kythira::host_node_id_text(_opt._node_id);
        if (!_opt._roles.has(kythira::layers::role::segments) ||
            !kythira::segment_node_of(_opt._segment_nodes, self)) {
            return;
        }
        // The local store's defaults: a replica's files must match what a
        // co-located replica would write (Requirement 9.7).
        _volumes = std::make_unique<kythira::segment_volume_service>(
            kythira::segment_volume_service_options{.data_dir = _opt._data_dir, .store = {}});
        // A volume already here at a newer epoch was moved here by a
        // replacement (or moved away and back): the catalog's epoch stands.
        std::map<std::string, std::uint64_t> held;
        for (const auto& [id, epoch] : _volumes->volumes()) {
            held[id] = epoch;
        }
        for (const auto& a : volume_assignments(_opt)) {
            const auto it = held.find(a._volume);
            if (a._segment_node == self && (it == held.end() || it->second < a._epoch)) {
                _volumes->assign(a._volume, a._epoch);
            }
        }
    }

    /// A segment node's listener: health and the volume API, nothing else.
    void start_segment_node() {
        https::server_config hc;
        hc.bind_address = _opt._listen_host;
        hc.port = _opt._listen_port;
        hc.tls_cert_path = _opt._tls_cert_path;
        hc.tls_key_path = _opt._tls_key_path;
        hc.insecure_plaintext = _opt._allow_plaintext;
        hc.client_ca_path = layer_client_ca_path();
        hc.max_body_bytes = _opt._max_body_bytes;
        hc.max_connections = _opt._max_connections;
        hc.tls_source = listener_tls_source();
        _server = std::make_unique<https::server>(
            hc,
            [this](const https::request& req, const https::request_context& ctx) {
                const std::string_view target = req.target();
                const auto path = target.substr(0, target.find('?'));
                if (path == kinesis::k_health_path &&
                    req.method() == boost::beast::http::verb::get) {
                    auto res = kinesis::gateway_detail::reply(req, 200, "ok\n", "text/plain");
                    res.set(kinesis::k_roles_header, _opt._roles.to_string());
                    return res;
                }
                // Only data nodes reach the volume API (task 3).
                if (_layer_guard) {
                    if (const auto v = _layer_guard->check(req, ctx); !v.permitted()) {
                        return kinesis::gateway_detail::reply(req, 403, v.reason + "\n",
                                                              "text/plain");
                    }
                }
                if (path == kinesis::k_volume_path) {
                    return kinesis::serve_volume(req, _opt._forward_secret, *_volumes,
                                                 std::chrono::system_clock::now());
                }
                return kinesis::gateway_detail::reply(req, 404, "not found\n", "text/plain");
            },
            [this](bool warning, std::string_view message) {
                _logger->log(warning ? kythira::log_level::warning : kythira::log_level::info,
                             "kinesis segment node: " + std::string(message), {});
            });
        _server->start();
        _started = true;
        std::cout << "kinesis_gateway_node " << kythira::host_node_id_text(_opt._node_id)
                  << " ready: segment node, volumes=" << _volumes->volumes().size()
                  << " kinesis=" << _server->port()
                  << (_opt._allow_plaintext ? " (http)" : " (https)") << std::endl;
    }

    /// The segment node's `{capacity, available}`, asked at most every few
    /// seconds; the last answer while it does not reply, nullopt before
    /// the first.
    [[nodiscard]] auto segment_space() -> std::optional<std::pair<std::uint64_t, std::uint64_t>> {
        const std::scoped_lock lock(_space_mu);
        const auto now = std::chrono::steady_clock::now();
        const std::scoped_lock store_lock(_store_mu);
        if (_remote != nullptr && (!_space || now - _space_at >= std::chrono::seconds{5})) {
            _space_at = now;
            try {
                _space = _remote->space();
            } catch (const std::exception&) {
                // Keep the last answer: a missed reply is not an empty disk.
            }
        }
        return _space;
    }

    /// KINESIS_AUTH=both: an access key id may be in the key file or in
    /// IAM, not both.
    [[nodiscard]] auto key_clash() const -> std::optional<std::string> {
        if (const auto clash = _authorizer->conflicting_keys(); !clash.empty()) {
            return "KINESIS_AUTH=both: IAM also has the static key " + clash.front() +
                   "; an access key id may be in one or the other";
        }
        return std::nullopt;
    }

    /// How long a proposal may still be submitted (`proposal_timing`): a
    /// local submission and one forward, each up to the command timeout.
    /// A write whose outcome is unknown fails that plus the clock allowance
    /// after it started, so a gateway in front waits longer than that.
    [[nodiscard]] auto proposal_deadlines() const -> kinesis::proposal_timing {
        kinesis::proposal_timing t;
        t.budget = _opt._command_timeout * 2;
        return t;
    }

    [[nodiscard]] static auto wall_ms() -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    auto make_raft_config(Host& host, const service_node::group_space& space) -> raft_config {
        const auto raft_dir = _opt._data_dir / "raft";
        // Sealed at rest when KYTHIRA_RAFT_LOG_KMS says so
        // (.kiro/specs/raft-log-encryption/); one key ring per data dir.
        const auto log_options = kythira::raft_log_options_for(
            _opt._data_dir, kythira::raft_log_encryption_settings::from_environment());
        raft_config cfg{
            .node_id = _opt._node_id,
            .network_client = typename types::network_client_type{host.client()},
            // With the membership group, its id (the space's last) is not
            // the stream host's.
            .network_server = _opt._membership.empty()
                                  ? host.server_for(space)
                                  : host.mux().view(space.first(), membership_group_id(space) - 1),
            .store_factory =
                [raft_dir, log_options](const std::uint64_t& group) {
                    return typename types::persistence_engine_type{raft_dir / std::to_string(group),
                                                                   log_options};
                },
        };
        cfg.state_machine_factory = [this](const std::uint64_t&) {
            return typename types::state_machine_type(
                kinesis::stream_state_machine<std::uint64_t>(_store.get(), _fetch));
        };
        cfg.logger = kythira::console_logger{_opt._log_level};
        cfg.logger_factory = [level = _opt._log_level](const std::uint64_t&) {
            return kythira::console_logger{level};
        };
        cfg.config._election_timeout_min = _opt._election_timeout_min;
        cfg.config._election_timeout_max = _opt._election_timeout_max;
        cfg.config._heartbeat_interval = _opt._heartbeat_interval;
        cfg.config._rpc_timeout = _opt._rpc_timeout;
        cfg.config._max_append_bytes = _opt._max_body_bytes;
        cfg.hibernation = kythira::hibernation_mode::off;
        cfg.executor_stripes = _opt._executor_stripes;
        cfg.policy_interval = _opt._policy_interval;
        cfg.partitioner = kythira::make_partitioner<std::string>(stream_partitioner{});
        // A replica an evacuation places here (task 13) is created when its
        // leader first reaches this node: the descriptor, membership
        // included, comes from a peer that holds the group.
        cfg.lookup_descriptor =
            [this](const std::uint64_t& group) -> std::optional<descriptor_type> {
            if (!_admin_peers) {
                return std::nullopt;
            }
            return lookup_descriptor_from_peers<descriptor_type>(
                *_admin_peers, _opt._forward_secret, other_data_gateways(), group);
        };
        // A data node on a volume reports its segment node's storage, so
        // the data layer's capacity policy counts the segment layer's room
        // (Requirement 10.6).
        if (_remote != nullptr) {
            cfg.capacity_probe = [this] {
                return segment_space().value_or(std::pair<std::uint64_t, std::uint64_t>{0, 0});
            };
        }
        return cfg;
    }

    /// Whether `name` is this node's key provider or its previous one.
    [[nodiscard]] auto uses_kms(std::string_view name) const -> bool {
        return _opt._kms == name || _opt._kms_previous == name;
    }

    /// The key provider `name` (`KINESIS_KMS` or `KINESIS_KMS_PREVIOUS`)
    /// from its settings; empty for `off`.
    auto make_kms_provider(const std::string& name) -> kinesis::key_provider {
        if (name == "local") {
            return kinesis::key_provider(kinesis::local_kms_provider(_opt._kms_passphrase));
        }
        if (name == "aws") {
            kinesis::aws_kms_config kc;
            kc._region = _opt._kms_region;
            kc._endpoint = _opt._kms_endpoint;
            // Read once at startup: nothing in the process changes its
            // environment.
            const auto env = [](const char* var) {
                const char* v = std::getenv(var);  // NOLINT(concurrency-mt-unsafe)
                return v != nullptr ? std::string(v) : std::string();
            };
            kc._credentials = [creds = kinesis::aws_kms_credentials{
                                   env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY"),
                                   env("AWS_SESSION_TOKEN")}] { return creds; };
            return kinesis::key_provider(kinesis::aws_kms_provider(std::move(kc)));
        }
        if (name == "kythira") {
            if (!_opt._kms_endpoint.empty()) {
                // A KMS on another cluster: signed as this gateway, which
                // the KMS trusts to forward the caller it serves.
                const auto env = [](const char* var) {
                    const char* v = std::getenv(var);  // NOLINT(concurrency-mt-unsafe)
                    return v != nullptr ? std::string(v) : std::string();
                };
                service_node::kms_https_config kc;
                kc.endpoint = "https://" + _opt._kms_endpoint;
                kc.region = _opt._kms_region;
                kc.access_key_id = env("AWS_ACCESS_KEY_ID");
                kc.secret_access_key = env("AWS_SECRET_ACCESS_KEY");
                kc.session_token = env("AWS_SESSION_TOKEN");
                kc.tls.ca_path = _opt._kms_ca;
                kc.tls.client_certificate = false;
                _kms_client = std::make_shared<service_node::kms_https_endpoint>(std::move(kc));
            }
            // Set before the listener opens (here, or in start() for the
            // co-located client) and never after: a plain read.
            return kinesis::key_provider(
                kinesis::kythira_kms_provider([this] { return _kms_client; }));
        }
        if (name == "pkcs11") {
            _kms_token = pkcs11::uri::parse(_opt._kms_pkcs11_uri);
            kinesis::pkcs11_kms_config kc;
            kc.token = _kms_token;
            kc.oaep = _opt._kms_pkcs11_oaep == "sha1" ? pkcs11::hash_algorithm::sha1
                                                      : pkcs11::hash_algorithm::sha256;
            // The module opens on first use, after start() has found the
            // co-located HSM when the URI names no library.
            return kinesis::key_provider(
                kinesis::pkcs11_kms_provider(std::move(kc), [this]() -> pkcs11::module {
                    if (_kms_token.module_path) {
                        return pkcs11::module::load(_kms_token);
                    }
                    if (!_hsm_pkcs11) {
                        throw kinesis::kms_error(kinesis::kms_failure::unavailable,
                                                 "The co-located virtual HSM is not running.");
                    }
                    return pkcs11::module(_hsm_pkcs11->backend_for(_opt._kms_pkcs11_identity));
                }));
        }
        return {};
    }

    /// The cluster adapter, the front end, the service, the gateway and
    /// the Lease API: everything a request reaches, built before any
    /// listener opens.
    void build_service() {
        // The settings' gateways, and any an evacuation named since (task
        // 13): a leader hint can name a node that joined.
        const auto address_of =
            [this](const kythira::host_node_id& id) -> std::optional<std::string> {
            const std::scoped_lock lock(_gateways_mu);
            const auto it = _gateways.find(id);
            return it == _gateways.end() ? std::nullopt : std::optional{it->second};
        };
        // On a volume, the guarded disk is the segment node's.
        _guard = _remote == nullptr ? std::make_unique<kinesis::disk_guard>(
                                          _opt._data_dir / "segments", _opt._disk_floor_bytes)
                                    : std::make_unique<kinesis::disk_guard>(
                                          _opt._disk_floor_bytes,
                                          [this]() -> std::optional<std::uint64_t> {
                                              if (auto s = segment_space()) {
                                                  return s->second;
                                              }
                                              return std::nullopt;
                                          },
                                          [] { return wall_ms(); }, std::chrono::seconds{5});
        _cluster =
            std::make_unique<cluster_type>(*_raft,
                                           kinesis::make_http_forwarder<kythira::host_node_id>(
                                               *_peers, _opt._forward_secret, address_of),
                                           _opt._command_timeout, &_write_limits, _guard.get());
        _cluster->set_proposal_timing(proposal_deadlines());
        // Transaction ops (resharding, task 11) go to the leading gateway,
        // and the host's lock resolver asks other groups' leaders the same
        // way.
        _cluster->set_txn_forwarder(kinesis::make_http_txn_forwarder<kythira::host_node_id>(
            *_peers, _opt._forward_secret, address_of));
        _raft->set_txn_forwarder([this](const std::vector<std::string>& keys,
                                        const std::vector<std::byte>& envelope,
                                        std::chrono::milliseconds timeout) {
            return _cluster->txn_send(keys, envelope, timeout);
        });

        const auto fc = make_front_end_config();
        _front_end = std::make_unique<front_end_type>(fc, *_authorizer);
        _service = std::make_unique<kinesis::kinesis_service<cluster_type>>(*_cluster,
                                                                            make_service_config());
        _service->register_with(*_front_end);
        // Authorization sees a stream's tags and resource policy (task 15).
        _front_end->set_resource_lookup(
            [this](std::string_view arn) { return _service->resource_facts_of(arn); });
        _gateway = std::make_unique<gateway_type>(
            *_front_end,
            [this](const std::string& key, const std::vector<std::byte>& command,
                   kinesis::admission mode, std::uint64_t deadline_ms) {
                return kinesis::forwarded_proposal(*_cluster, key, command, mode, deadline_ms);
            },
            _store.get(), _opt._forward_secret);
        _gateway->set_roles(_opt._roles);
        _gateway->set_layer_guard(_layer_guard, _layer_guard != nullptr);
        _gateway->set_volume_service(_volumes.get());
        _leases = std::make_unique<kinesis::lease_api<cluster_type, authorizer_type>>(
            *_cluster, *_authorizer, fc);
        _gateway->set_lease_handler(
            [this](const kinesis::front_end_request& r) { return _leases->handle(r); });
        if (_opt._metrics) {
            _gateway->set_metrics_handler(
                [this] { return _service->metrics_text() + data_api_metrics_text(); });
        }
        // The data-layer API (independent layers task 6): front ends without
        // a replica read and propose through this node's replicas.
        _local_data = std::make_unique<kinesis::local_data_access<cluster_type>>(*_cluster);
        _gateway->set_data_api(kinesis::data_api_deps_over(*_raft, *_cluster, *_local_data,
                                                           std::function(address_of)));
        _gateway->set_data_api_observer(
            [this](std::string_view path, unsigned status, std::string_view request_id) {
                note_data_api_call(path, status, request_id);
            });
        _gateway->set_txn_handler(
            [this](const std::vector<std::string>& keys, const std::vector<std::byte>& envelope) {
                return _cluster->txn_submit_local(keys, envelope);
            });
        wire_layers([this](const kinesis::authenticated_call& c) { return _leases->execute(c); },
                    [this] { return _service->metrics_text() + data_api_metrics_text(); });
        build_migration_admin();
    }

    /// The task 8 half of every node's wiring, once its front end and
    /// gateway exist: with `front_end`, serve the front-end API to gateways
    /// on other nodes; with `gateway` and no `front_end`, hand calls to
    /// KINESIS_FRONT_ENDS. The in-process producer is published only by a
    /// node that runs both, since it is the gateway and the front end in
    /// one call (Requirement 12.3); elsewhere DynamoDB's streaming
    /// destination misses the registry and uses its network client.
    void wire_layers(
        std::function<aws_json::http_response(const kinesis::authenticated_call&)> lease,
        std::function<std::string()> metrics) {
        using kythira::layers::role;
        if (_opt._roles.has(role::front_end)) {
            kinesis::front_end_routes routes;
            routes._execute = [this](kinesis::authenticated_call& c) {
                auto r = _front_end->execute(c);
                return kinesis::front_end_routes::execution{std::move(r._response),
                                                            std::move(r._events)};
            };
            routes._lease = std::move(lease);
            if (_opt._metrics) {
                routes._metrics = std::move(metrics);
            }
            _fe_server = std::make_unique<kinesis::front_end_server>(std::move(routes));
            _gateway->set_front_end_server(_fe_server.get());
        } else if (_opt._roles.has(role::gateway)) {
            wire_remote_front_ends();
        }
        _gateway->set_drain_hook([this] {
            if (_server) {
                _server->stop_accepting();
            }
        });
        if (publishes_put_records(_opt._roles)) {
            _producer = std::make_shared<producer_type>(*_front_end);
        }
    }

    /// A gateway without a local front end: calls go to KINESIS_FRONT_ENDS
    /// over a client whose timeout covers a front end's longest call (a
    /// write's commit timeout, then its own data-layer retries, or a write
    /// whose outcome is unknown waiting out its deadline and the clock
    /// allowance).
    void wire_remote_front_ends() {
        _fe_peers = std::make_unique<kinesis::peer_client>(kinesis::peer_client_config{
            ._tls = !_opt._allow_plaintext,
            ._ca_path = _opt._peer_ca_path,
            ._cert_path = layer_cert_path(),
            ._key_path = layer_key_path(),
            ._timeout = _opt._command_timeout * 2 + proposal_deadlines().clock_skew +
                        std::chrono::seconds{5},
            ._user_agent = std::string(kinesis::k_peer_user_agent),
        });
        _remote_fe = std::make_shared<kinesis::remote_front_ends>(
            _opt._front_ends,
            kinesis::make_http_front_end_transport(*_fe_peers, _opt._forward_secret));
        _front_end->set_operations_served_elsewhere(
            kinesis::kinesis_service<kinesis::data_access>::k_operations);
        _gateway->set_remote_front_ends(_remote_fe);
        _gateway->set_lease_authenticator(
            [this, fc = make_front_end_config()](const kinesis::front_end_request& r) {
                return kinesis::authenticate_lease_request(*_authorizer, fc, r);
            });
    }

    /// A gateway alone (task 8): no store, no Raft, no data access and no
    /// handlers. Its front end object only frames, decodes and verifies;
    /// every call goes to a front end in KINESIS_FRONT_ENDS. `/metrics` is
    /// a front end's, executed there, with this gateway's own counters
    /// after it.
    void build_gateway_node() {
        _front_end = std::make_unique<front_end_type>(make_front_end_config(), *_authorizer);
        _gateway = std::make_unique<gateway_type>(
            *_front_end,
            [](const std::string&, const std::vector<std::byte>&, kinesis::admission,
               std::uint64_t) { return kinesis::forward_answer{}; },
            nullptr, _opt._forward_secret);
        _gateway->set_roles(_opt._roles);
        _gateway->set_layer_guard(_layer_guard, _layer_guard != nullptr);
        wire_layers({}, {});
        if (_opt._metrics) {
            _gateway->set_metrics_handler(
                [this] { return _remote_fe->metrics().value_or("") + gateway_metrics_text(); });
        }
    }

    /// A gateway's own counters, in the Prometheus text format.
    [[nodiscard]] auto gateway_metrics_text() const -> std::string {
        std::ostringstream out;
        const auto line = [&out](std::string_view name, double v) {
            out << "# TYPE kythira_kinesis_gateway_" << name << " gauge\n"
                << "kythira_kinesis_gateway_" << name << ' ' << v << '\n';
        };
        if (_remote_fe) {
            auto& st = _remote_fe->stats();
            line("front_end_calls", static_cast<double>(st._calls.load()));
            line("front_end_failovers", static_cast<double>(st._failovers.load()));
            line("front_end_unplaced", static_cast<double>(st._unplaced.load()));
            line("front_end_unanswered", static_cast<double>(st._unanswered.load()));
            line("streams_relayed", static_cast<double>(st._streams_relayed.load()));
            line("streams_broken", static_cast<double>(st._streams_broken.load()));
            line("front_ends", static_cast<double>(_remote_fe->front_ends().addresses().size()));
            line("front_ends_suspect", static_cast<double>(_remote_fe->front_ends().suspects()));
            const auto answered = _remote_fe->answered_by_front_end();
            if (!answered.empty()) {
                out << "# TYPE kythira_kinesis_gateway_front_end_answered_total counter\n";
                for (const auto& [address, n] : answered) {
                    out << "kythira_kinesis_gateway_front_end_answered_total{front_end=\""
                        << address << "\"} " << n << '\n';
                }
            }
        }
        if (_gateway) {
            line("in_flight", static_cast<double>(_gateway->in_flight()));
            line("draining", _gateway->draining() ? 1.0 : 0.0);
        }
        return out.str();
    }

    /// A front end without the `data` role (task 7): the same front end,
    /// service, Lease API and gateway as a data node's, over the data-layer
    /// API of the data nodes KINESIS_DATA_NODES names instead of a cluster.
    /// No Raft group, no store, no internal routes: a write is proposed on
    /// the data node that leads its group, a read answered by a replica.
    void build_front_end_node() {
        kinesis::remote_data_options ro;
        ro._proposals = proposal_deadlines();
        // A call the data layer never answered, with what each data node
        // said on the way: at most one line a second, so a node kill does
        // not flood the log.
        ro._on_failure = [this, last = std::make_shared<std::atomic<std::int64_t>>(0)](
                             std::string_view trail) {
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now().time_since_epoch())
                                 .count();
            auto prev = last->load();
            if (now - prev < 1000 || !last->compare_exchange_strong(prev, now)) {
                return;
            }
            _logger->log(kythira::log_level::warning,
                         kinesis::with_request_id("kinesis front end: data-layer call failed: " +
                                                  std::string(trail)),
                         {});
        };
        _remote_data = std::make_unique<kinesis::remote_data_access>(
            _opt._data_nodes, kinesis::make_http_data_transport(*_peers, _opt._forward_secret),
            std::move(ro));
        const auto fc = make_front_end_config();
        _front_end = std::make_unique<front_end_type>(fc, *_authorizer);
        _remote_service = std::make_unique<kinesis::kinesis_service<kinesis::data_access>>(
            *_remote_data, make_service_config());
        _remote_service->register_with(*_front_end);
        _front_end->set_resource_lookup(
            [this](std::string_view arn) { return _remote_service->resource_facts_of(arn); });
        // A forwarded write or segment fetch never comes here (no peer
        // names this node), and would find nothing to propose to.
        _gateway = std::make_unique<gateway_type>(
            *_front_end,
            [](const std::string&, const std::vector<std::byte>&, kinesis::admission,
               std::uint64_t) { return kinesis::forward_answer{}; },
            nullptr, _opt._forward_secret);
        _gateway->set_roles(_opt._roles);
        _gateway->set_layer_guard(_layer_guard, _layer_guard != nullptr);
        _remote_leases =
            std::make_unique<kinesis::lease_api<kinesis::data_access, authorizer_type>>(
                *_remote_data, *_authorizer, fc);
        _gateway->set_lease_handler(
            [this](const kinesis::front_end_request& r) { return _remote_leases->handle(r); });
        if (_opt._metrics) {
            _gateway->set_metrics_handler([this] { return _remote_service->metrics_text(); });
        }
        wire_layers(
            [this](const kinesis::authenticated_call& c) { return _remote_leases->execute(c); },
            [this] { return _remote_service->metrics_text(); });
    }

    /// OTLP traces (task 17): a span per call on every layer, sent from the
    /// exporter's own thread. One sink per process: kythira_node's other
    /// modules record no spans.
    void start_tracing() {
#ifdef KYTHIRA_KINESIS_OTLP
        if (_opt._otlp_endpoint.empty()) {
            return;
        }
        kythira::otlp_export_config cfg;
        cfg.endpoint_base_url = _opt._otlp_endpoint;
        cfg.headers = _opt._otlp_headers;
        kythira::otlp_resource res;
        res.service_name = "kythira-kinesis";
        res.service_instance_id = kythira::host_node_id_text(_opt._node_id);
        res.extra_attributes.emplace_back("kythira.roles", _opt._roles.to_string());
        kythira::tracing::set_span_sink(
            kythira::tracing::make_otlp_span_sink(std::move(cfg), std::move(res)));
        _tracing = true;
        log_info("kinesis: OTLP traces to " + _opt._otlp_endpoint + "/v1/traces");
#endif
    }

    /// Whether this node holds a replica of the layer membership group.
    [[nodiscard]] auto membership_voter() const -> bool {
        return std::any_of(_opt._membership.begin(), _opt._membership.end(),
                           [this](const auto& v) { return v.first == _opt._node_id; });
    }

    /// Where the other layers reach this node: KINESIS_ADVERTISE, else this
    /// host's name and the internal (else API) listener's port.
    [[nodiscard]] auto advertised_address() const -> std::string {
        if (!_opt._advertise.empty()) {
            return _opt._advertise;
        }
        std::array<char, 256> name{};
        if (::gethostname(name.data(), name.size() - 1) != 0 || name[0] == '\0') {
            std::snprintf(name.data(), name.size(), "localhost");
        }
        const auto port = _opt._internal_port != 0 ? _opt._internal_port : _opt._listen_port;
        return std::string(name.data()) + ':' + std::to_string(port);
    }

    /// The layer membership group (tasks 11 and 12): every node announces
    /// itself, reports its load and follows its drain state each
    /// KINESIS_MEMBERSHIP_INTERVAL_MS, and a gateway without a front end
    /// and a front end without data route over the live lists. A voter
    /// also runs the capacity loop, which acts only while its replica
    /// leads.
    void start_membership() {
        if (_opt._membership.empty()) {
            return;
        }
        std::vector<std::string> voters;
        for (const auto& [id, address] : _opt._membership) {
            voters.push_back(address);
        }
        _member_remote = std::make_unique<kinesis::membership::remote_group>(
            std::move(voters), kinesis::membership::http_transport(*_peers, _opt._forward_secret));
        kythira::layers::layer_member self;
        self.id = kythira::host_node_id_text(_opt._node_id);
        self.roles = _opt._roles;
        self.address = advertised_address();
        self.placement_group = _opt._placement_group;
        kinesis::membership::round_hooks h;
        h._propose = [this](std::vector<std::byte> c) {
            return _member_remote->propose(std::move(c));
        };
        h._list = [this]() -> std::optional<std::vector<kythira::layers::layer_member>> {
            if (_member_group) {
                return _member_group->read();
            }
            return _member_remote->list();
        };
        h._counters = [this] {
            kythira::layers::load_meter::counters c;
            c.open_streams = _gateway->stats()._open_streams.load();
            c.requests = _gateway->stats()._requests.load();
            c.cpu_seconds = kythira::layers::process_cpu_seconds();
            return c;
        };
        if (_remote_fe) {
            h._front_ends = [this](std::vector<std::string> v) {
                _remote_fe->front_ends().replace(std::move(v));
            };
        }
        if (_remote_data) {
            h._data_nodes = [this](std::vector<std::string> v) {
                _remote_data->routes().set_seeds(std::move(v));
            };
        }
        h._begin_drain = [this] {
            // Gateways stop choosing this node once they read the list; a
            // call that reaches it meanwhile is refused as not executed, so
            // they take it elsewhere.
            _gateway->begin_drain();
            if (_fe_server) {
                _fe_server->drain();
            }
        };
        h._busy = [this] {
            return _gateway->in_flight() > 0 || _gateway->stats()._open_streams.load() > 0;
        };
        h._log = [this](const std::string& m) { log_info(m); };
        _member_round = std::make_unique<kinesis::membership::member_round>(
            std::move(self), _opt._membership_interval, _opt._drain_timeout, std::move(h));
        _member_running = true;
        _member_thread = std::thread([this] {
            std::unique_lock lock(_member_mu);
            while (_member_running) {
                lock.unlock();
                try {
                    _member_round->tick(std::chrono::steady_clock::now(), wall_ms());
                    const std::scoped_lock seen(_member_seen_mu);
                    _member_seen = _member_round->members();
                } catch (const std::exception& e) {
                    log_warning(std::string("kinesis membership: round failed: ") + e.what());
                }
                lock.lock();
                _member_cv.wait_for(lock, _opt._membership_interval,
                                    [this] { return !_member_running; });
            }
        });
        if (_capacity_runner) {
            _capacity_runner->start();
        }
    }

    void stop_membership() {
        if (_capacity_runner) {
            _capacity_runner->stop();
        }
        {
            const std::scoped_lock lock(_member_mu);
            _member_running = false;
        }
        _member_cv.notify_all();
        if (_member_thread.joinable()) {
            _member_thread.join();
        }
    }

    /// The member list the last round read, for the admin listing.
    [[nodiscard]] auto member_list() const -> std::vector<kythira::layers::layer_member> {
        const std::scoped_lock lock(_member_seen_mu);
        return _member_seen;
    }

    /// A front end without data learns the routes and looks up every data
    /// node's name as soon as it starts, and again every
    /// `k_route_warm_interval`, rather than on its first call: a name it
    /// first looks up while DNS stalls (rootless Podman's aardvark-dns,
    /// around a data node's restart) is one it cannot dial, and the
    /// leader's was the one it needed (route_cache::warm). Retried each
    /// second until a data node answers.
    void start_route_warmer() {
        if (!_remote_data) {
            return;
        }
        _warming = true;
        _warmer = std::thread([this] {
            bool warmed = false;
            std::unique_lock lock(_warm_mu);
            while (_warming) {
                lock.unlock();
                warmed = _remote_data->routes().warm() || warmed;
                lock.lock();
                _warm_cv.wait_for(lock, warmed ? k_route_warm_interval : std::chrono::seconds{1},
                                  [this] { return !_warming; });
            }
        });
    }

    [[nodiscard]] auto make_front_end_config() const -> kinesis::front_end_config {
        kinesis::front_end_config fc;
        fc._region = _opt._region;
        fc._partition = _opt._partition;
        return fc;
    }

    /// The service's settings, the same on every front end: a data node's
    /// and one without data must sign iterators alike and open the same
    /// data keys, or a client moved between them fails.
    auto make_service_config() -> kinesis::kinesis_service_config {
        kinesis::kinesis_service_config sc;
        sc._cluster_profile = _profile;
        sc._limits = kinesis::kinesis_limits::for_region(_opt._region);
        // Every gateway must sign iterators with the same key, or a client's
        // next GetRecords on another node fails; a lone node without a
        // forwarding secret gets the service's random key.
        if (!_opt._iterator_keys_file.empty()) {
            sc._iterator_keys = kinesis::parse_iterator_keys(
                read_file(_opt._iterator_keys_file, "KINESIS_ITERATOR_KEYS_FILE"));
        } else if (!_opt._forward_secret.empty()) {
            sc._iterator_keys = kinesis::derived_iterator_key(_opt._forward_secret);
        }
        // Encryption at rest (task 14), and the provider older data keys
        // name (KMS task 15).
        sc._kms = make_kms_provider(_opt._kms);
        sc._kms_name = _opt._kms;
        // Channels seal delivered objects with the same provider (task 19).
        _channel_kms = sc._kms;
        sc._kms_caller_ttl = _opt._kms_caller_ttl;
        if (_opt._kms_previous != "off") {
            sc._kms_previous.emplace(_opt._kms_previous, make_kms_provider(_opt._kms_previous));
            sc._kms_untagged = _opt._kms_previous;
        }
        return sc;
    }

    /// Every voter, as volume records name replicas.
    [[nodiscard]] auto volume_replicas() const -> std::vector<std::string> {
        std::vector<std::string> out;
        for (const auto& id : _voters) {
            out.push_back(kythira::host_node_id_text(id));
        }
        return out;
    }

    [[nodiscard]] auto saved_assignment_path() const -> std::filesystem::path {
        return _opt._data_dir / "volume-assignment.json";
    }

    /// The assignment this node last read from the catalog, if it saved
    /// one for itself.
    [[nodiscard]] auto saved_assignment(const std::string& self) const
        -> std::optional<kythira::volume_assignment> {
        std::ifstream in(saved_assignment_path());
        if (!in) {
            return std::nullopt;
        }
        const std::string text((std::istreambuf_iterator<char>(in)), {});
        auto a = kythira::decode_volume_assignment(text);
        if (!a || a->_replica != self) {
            return std::nullopt;
        }
        return a;
    }

    /// Writes `a` through a temporary file and a rename, so a crash leaves
    /// the old assignment or the new one.
    void save_assignment(const kythira::volume_assignment& a) const {
        const auto path = saved_assignment_path();
        auto tmp = path;
        tmp += ".tmp";
        {
            std::ofstream out(tmp, std::ios::trunc);
            out << kythira::encode_volume_assignment(a) << "\n";
            out.flush();
            if (!out) {
                throw std::runtime_error("kinesis: cannot write " + tmp.string());
            }
        }
        std::filesystem::rename(tmp, path);
    }

    /// One volume keeper pass (task 10). When the catalog says this node's
    /// volume is somewhere other than where it opened it, the node saves
    /// the new assignment and reports itself unhealthy: a restart opens
    /// the new volume and restores into it from its snapshot and peers.
    void keep_volumes() {
        if (!_keeper) {
            return;
        }
        try {
            const auto p = _keeper->pass(_cluster->now_ms());
            if (p._seeded + p._replaced + p._unplaceable > 0) {
                log_info("kinesis volumes: seeded=" + std::to_string(p._seeded) +
                         " replaced=" + std::to_string(p._replaced) +
                         " unplaceable=" + std::to_string(p._unplaceable) +
                         " failures=" + std::to_string(p._failures));
            }
            std::optional<kythira::volume_assignment> opened;
            bool on_volume = false;
            {
                const std::scoped_lock lock(_store_mu);
                opened = _opened;
                on_volume = _remote != nullptr;
            }
            if (!opened || (p._self && *p._self == *opened)) {
                return;
            }
            // A store move (task 13) saved its new record here before the
            // catalog took it: publish it, never restart away from it.
            if (!p._self || p._self->_epoch < opened->_epoch) {
                if (publish_assignment(*opened, p._self ? p._self->_epoch : 0)) {
                    log_info("kinesis: published this node's segment store record at epoch " +
                             std::to_string(opened->_epoch));
                }
                return;
            }
            if (!on_volume) {
                return;
            }
            const std::scoped_lock lock(_moved_mu);
            if (!_volume_moved.empty()) {
                return;
            }
            save_assignment(*p._self);
            _volume_moved = "segment volume " + p._self->_volume + " moved to segment node " +
                            p._self->_segment_node + " at epoch " +
                            std::to_string(p._self->_epoch) +
                            "; restart this node to restore into it";
            log_info("kinesis: " + _volume_moved);
        } catch (const std::exception& e) {
            log_info(std::string("kinesis volumes: pass failed: ") + e.what());
        }
    }

    // ── live migration (kinesis-independent-layers task 13) ─────────────────

    /// A node without the `data` role refuses to start while its data
    /// directory holds Raft replicas (Requirement 11.3): they would be
    /// silently abandoned. An evacuation's release, or
    /// KINESIS_DISCARD_REPLICAS, lets it start and deletes them.
    [[nodiscard]] auto check_held_replicas() const -> std::optional<std::string> {
        if (_opt._data_dir.empty()) {
            return std::nullopt;
        }
        if (_opt._roles.has(kythira::layers::role::data)) {
            // Back as a data node: an earlier release no longer holds, so a
            // later start without the role refuses again until the next
            // evacuation of this node is released.
            std::error_code ec;
            std::filesystem::remove(kinesis::released_marker(_opt._data_dir), ec);
            return std::nullopt;
        }
        const auto held = kinesis::held_replica_dirs(_opt._data_dir);
        if (held.empty()) {
            return std::nullopt;
        }
        std::error_code ec;
        const bool released = std::filesystem::exists(kinesis::released_marker(_opt._data_dir), ec);
        if (!released && !_opt._discard_replicas) {
            return "KINESIS_ROLES=" + _opt._roles.to_string() + " has no data role, but " +
                   (_opt._data_dir / "raft").string() + " holds " + std::to_string(held.size()) +
                   " Raft replica(s). Evacuate this node first (POST " +
                   std::string(kinesis::k_admin_path_prefix) +
                   "evacuate, then release), or set KINESIS_DISCARD_REPLICAS=true to delete them";
        }
        std::filesystem::remove_all(_opt._data_dir / "raft", ec);
        if (ec) {
            return "cannot delete " + (_opt._data_dir / "raft").string() + ": " + ec.message();
        }
        // The node has left the groups it founded: a later start with the
        // data role must join (take replicas only from an evacuation), not
        // bootstrap empty groups under its old membership.
        std::ofstream(kinesis::left_marker(_opt._data_dir), std::ios::trunc)
            << "this node's replicas were deleted after it left its groups\n";
        return std::nullopt;
    }

    [[nodiscard]] auto learned_peers_path() const -> std::filesystem::path {
        return _opt._data_dir / "kinesis-peers.json";
    }

    /// Targets an evacuation named before a restart: the cluster must still
    /// reach a node its settings do not list.
    void load_learned_peers() {
        std::ifstream in(learned_peers_path());
        if (!in) {
            return;
        }
        const std::string text((std::istreambuf_iterator<char>(in)), {});
        std::error_code ec;
        const auto v = boost::json::parse(text, ec);
        if (ec || !v.is_array()) {
            log_info("kinesis migration: ignoring malformed " + learned_peers_path().string());
            return;
        }
        for (const auto& e : v.as_array()) {
            std::string why;
            auto r = kinesis::parse_evacuation_request(
                boost::json::serialize(
                    boost::json::object{{"node", "0"}, {"targets", boost::json::array{e}}}),
                why);
            if (r && !r->_targets.empty()) {
                apply_target(r->_targets.front());
            }
        }
    }

    /// Dials `t` for Raft and addresses its gateway; saved for restarts.
    void learn_target(const kinesis::migration_target& t) {
        apply_target(t);
        const std::scoped_lock lock(_gateways_mu);
        _learned.insert_or_assign(t._id, t);
        boost::json::array out;
        for (const auto& [id, target] : _learned) {
            boost::json::object o;
            o["id"] = kythira::host_node_id_text(id);
            o["raft"] = target._raft;
            o["gateway"] = target._gateway;
            out.push_back(std::move(o));
        }
        auto tmp = learned_peers_path();
        tmp += ".tmp";
        {
            std::ofstream f(tmp, std::ios::trunc);
            f << boost::json::serialize(out) << "\n";
        }
        std::error_code ec;
        std::filesystem::rename(tmp, learned_peers_path(), ec);
    }

    void apply_target(const kinesis::migration_target& t) {
        if (t._id == _opt._node_id) {
            return;
        }
        if (!t._raft.empty() && _raft_client) {
            _raft_client(t._id, t._raft);
        }
        if (!t._gateway.empty()) {
            const std::scoped_lock lock(_gateways_mu);
            _gateways.insert_or_assign(t._id, t._gateway);
        }
    }

    /// Every other data node's gateway: the settings' and the learned.
    [[nodiscard]] auto other_data_gateways() const -> std::vector<std::string> {
        std::vector<std::string> out;
        const std::scoped_lock lock(_gateways_mu);
        for (const auto& [id, gw] : _gateways) {
            if (id != _opt._node_id) {
                out.push_back(gw);
            }
        }
        return out;
    }

    // ── layer identity (kinesis-independent-layers task 3) ──────────────────
    // With KINESIS_LAYER_CLUSTER, the node's API certificate is also its
    // layer identity: presented to every peer it calls, and the peers'
    // checked against KINESIS_PEER_CA. Without it, nothing changes: no
    // client certificate, and the forward secret alone admits a peer.

    [[nodiscard]] auto layer_cert_path() const -> std::string {
        return _opt._layer_cluster.empty() ? std::string() : _opt._tls_cert_path;
    }
    [[nodiscard]] auto layer_key_path() const -> std::string {
        return _opt._layer_cluster.empty() ? std::string() : _opt._tls_key_path;
    }
    [[nodiscard]] auto layer_client_ca_path() const -> std::string {
        return _opt._layer_cluster.empty() ? std::string() : _opt._peer_ca_path;
    }

    /// Checks this node's certificate names its identity, and builds the
    /// guard every listener checks callers with.
    [[nodiscard]] auto load_layer_identity() -> std::optional<std::string> {
        if (_opt._layer_cluster.empty()) {
            return std::nullopt;
        }
        if (auto fault = kinesis::own_identity_fault(
                read_file(_opt._tls_cert_path, "KINESIS_TLS_CERT"), _opt._layer_cluster,
                kythira::host_node_id_text(_opt._node_id), _opt._roles)) {
            return fault;
        }
        // Requirement 7.5: an identity the CA revoked is refused on its
        // next request, whatever route it calls.
        std::function<bool(std::string_view)> revoked;
        if (!_opt._layer_crl_path.empty()) {
            try {
                auto crl = std::make_shared<const kythira::layers::revocation_list>(
                    _opt._layer_crl_path, read_file(_opt._peer_ca_path, "KINESIS_PEER_CA"),
                    std::chrono::seconds{1},
                    [this](const std::string& m) { log_warning("kinesis layer identity: " + m); });
                revoked = [crl](std::string_view serial) { return crl->revoked(serial); };
            } catch (const std::invalid_argument& e) {
                return "KINESIS_LAYER_CRL: " + std::string(e.what());
            }
        }
        _layer_guard = std::make_shared<const kythira::layers::route_guard>(
            kythira::layers::route_guard_options{
                .service = std::string(kinesis::k_layer_service),
                .cluster = _opt._layer_cluster,
                .rules =
                    kinesis::layer_route_rules(kinesis::k_segment_path, kinesis::k_volume_path),
                .forward_secret = {},
                .revoked = std::move(revoked),
            });
        return std::nullopt;
    }

    /// Where every listener takes its certificate from (Requirement 7.5):
    /// over TLS with `KINESIS_TLS_RELOAD_MS`, the files, polled, so a
    /// certificate replaced on disk serves the next handshake with no
    /// restart; otherwise none (the files, read once at start). One source
    /// for all of the node's listeners. A replacement that does not load (a
    /// key that does not match the chain, a half-written file) keeps the
    /// current certificate and is logged.
    [[nodiscard]] auto listener_tls_source() -> std::shared_ptr<kythira::tls_material_source> {
        if (_opt._allow_plaintext || _opt._tls_reload.count() == 0) {
            return nullptr;
        }
        if (!_tls_files) {
            _tls_files = std::make_shared<kythira::file_tls_material_source>(
                kythira::tls_material_paths{
                    .certificate_chain_path = _opt._tls_cert_path,
                    .private_key_path = _opt._tls_key_path,
                    .root_certificates_path = {},
                },
                _opt._tls_reload, [this](std::string_view m) {
                    log_warning("kinesis listener certificate: " + std::string(m));
                });
        }
        return _tls_files;
    }

    void build_migration_admin() {
        _admin_peers = std::make_unique<kinesis::peer_client>(kinesis::peer_client_config{
            ._tls = !_opt._allow_plaintext,
            ._ca_path = _opt._peer_ca_path,
            ._cert_path = layer_cert_path(),
            ._key_path = layer_key_path(),
            ._timeout = std::chrono::milliseconds{2000},
            ._user_agent = std::string(kinesis::k_peer_user_agent),
        });
        typename migration_admin<raft_host>::hooks h;
        h._learn_target = [this](const kinesis::migration_target& t) { learn_target(t); };
        h._peer_gateways = [this] { return other_data_gateways(); };
        h._release = [this] {
            std::ofstream marker(kinesis::released_marker(_opt._data_dir), std::ios::trunc);
            marker << "released by an evacuation\n";
            log_info("kinesis migration: released; this node may restart without the data role");
        };
        h._unrelease = [this] {
            std::error_code ec;
            if (std::filesystem::remove(kinesis::released_marker(_opt._data_dir), ec)) {
                log_info("kinesis migration: an evacuation targets this node; release withdrawn");
            }
        };
        h._store_move = [this](const https::request& req) { return store_move_route(req); };
        h._volume = [this](const https::request& req) { return volume_route(req); };
        h._node = [this](const https::request& req) {
            return kinesis::gateway_detail::reply(req, 200, boost::json::serialize(node_view()),
                                                  "application/json");
        };
        h._cluster = [this](const https::request& req) {
            return kinesis::gateway_detail::reply(req, 200, boost::json::serialize(cluster_view()),
                                                  "application/json");
        };
        h._log = [this](const std::string& m) { log_info(m); };
        _migration = std::make_unique<migration_admin<raft_host>>(
            *_raft, _opt._node_id, _voters.size(), *_admin_peers, _opt._forward_secret,
            std::move(h));
        _gateway->set_admin_handler(
            [this](const https::request& req, std::string_view op, std::string_view query) {
                return _migration->handle(req, op, query);
            });
    }

    /// Writes this replica's segment store record through the catalog,
    /// replacing the one at `expected`.
    auto publish_assignment(const kythira::volume_assignment& a, std::uint64_t expected) -> bool {
        const kinesis::volume_assignment_command c{._replica = a._replica,
                                                   ._segment_node = a._segment_node,
                                                   ._volume = a._volume,
                                                   ._expected_epoch = expected,
                                                   ._epoch = a._epoch};
        const auto r = _cluster->propose(kinesis::volume_key(a._replica),
                                         kinesis::encode_command(c), kinesis::admission::none);
        return r && r->_status == kinesis::apply_status::ok;
    }

    [[nodiscard]] auto health_state() const -> service_node::module_health {
        if (!_started) {
            return {false, "not started"};
        }
        // A replica whose volume does not answer has stopped applying
        // (Requirement 9.5): say so, so the data layer replaces it.
        {
            const std::scoped_lock lock(_store_mu);
            if (_remote != nullptr && !_volume_reachable.load(std::memory_order_acquire)) {
                return {false, "segment volume " + _remote->volume() +
                                   " is unreachable on segment node " + _volume_node};
            }
        }
        // Placement moved this node's volume: it restarts into the new one.
        {
            const std::scoped_lock lock(_moved_mu);
            if (!_volume_moved.empty()) {
                return {false, _volume_moved};
            }
        }
        return {true, {}};
    }

    /// Counts a data-layer API call this node served, by kind (the path's
    /// last segment) and status, and logs one that failed on this side
    /// (an unavailable answer, not a routing correction the front end
    /// follows) with the client request it served (task 17).
    void note_data_api_call(std::string_view path, unsigned status, std::string_view request_id) {
        auto kind = path.substr(path.rfind('/') + 1);
        {
            const std::scoped_lock lock(_data_api_mu);
            ++_data_api_calls[{std::string(kind), status}];
        }
        if (status >= kinesis::data_api::k_unavailable) {
            _logger->log(kythira::log_level::warning,
                         "kinesis data node: data-layer " + std::string(kind) + " answered " +
                             std::to_string(status) +
                             (request_id.empty() ? std::string()
                                                 : " [request " + std::string(request_id) + "]"),
                         {});
        }
    }

    /// The data-layer API counters and the segment barriers' timing in the
    /// Prometheus text format.
    [[nodiscard]] auto data_api_metrics_text() const -> std::string {
        std::ostringstream out;
        if (_raft) {
            const auto& b = kythira::kinesis::barrier_timing();
            out << "# TYPE kythira_kinesis_segment_barrier_seconds summary\n"
                << "kythira_kinesis_segment_barrier_seconds_count " << b._count.load() << '\n'
                << "kythira_kinesis_segment_barrier_seconds_sum "
                << static_cast<double>(b._nanos.load()) / 1e9 << '\n'
                << "# TYPE kythira_kinesis_segment_barrier_max_seconds gauge\n"
                << "kythira_kinesis_segment_barrier_max_seconds "
                << static_cast<double>(b._max_nanos.load()) / 1e9 << '\n';
        }
        const std::scoped_lock lock(_data_api_mu);
        if (_data_api_calls.empty()) {
            return out.str();
        }
        out << "# TYPE kythira_kinesis_data_api_served_total counter\n";
        for (const auto& [k, n] : _data_api_calls) {
            out << "kythira_kinesis_data_api_served_total{kind=\"" << k.first << "\",status=\""
                << k.second << "\"} " << n << '\n';
        }
        return out.str();
    }

    /// Whether this replica cannot apply on its volume: the segment node
    /// stopped answering, or the catalog moved the volume elsewhere and the
    /// node waits for its restart.
    [[nodiscard]] auto volume_lost() const -> bool {
        {
            const std::scoped_lock lock(_store_mu);
            if (_remote != nullptr && !_volume_reachable.load(std::memory_order_acquire)) {
                return true;
            }
        }
        const std::scoped_lock lock(_moved_mu);
        return !_volume_moved.empty();
    }

    /// A replica whose volume is lost has stopped applying (the store
    /// throws, and the halt policy keeps it from skipping the entry), but
    /// Raft still lets it lead: a leader that cannot apply fails every
    /// write it commits, so its groups would serve nothing until the
    /// volume came back or the node restarted. Requirement 13.4 wants the
    /// groups to keep serving on their remaining quorum, so each group
    /// this node leads hands leadership to another voter (`scatter`, a
    /// TimeoutNow transfer). The followers' logs are complete, only this
    /// node's apply is stuck, so the transfer needs nothing from the
    /// volume. Called from the driver thread only.
    void shed_leadership() {
        if (!volume_lost()) {
            _shedding.clear();
            return;
        }
        for (const auto& g : _raft->group_ids()) {
            auto* n = _raft->group_node(g);
            if (n == nullptr || !n->is_leader()) {
                _shedding.erase(g);
                continue;
            }
            if (auto it = _shedding.find(g); it != _shedding.end()) {
                if (!it->second.wait(std::chrono::milliseconds{0})) {
                    continue;  // a transfer still in flight
                }
                _shedding.erase(it);
            }
            try {
                _shedding.emplace(g, _raft->scatter(g, std::chrono::milliseconds{5000}));
                _logger->log(kythira::log_level::warning,
                             "kinesis: segment volume lost; handing leadership of group " +
                                 std::to_string(g) + " to another voter",
                             {});
            } catch (const std::exception& e) {
                _logger->log(
                    kythira::log_level::warning,
                    "kinesis: cannot hand over group " + std::to_string(g) + ": " + e.what(), {});
            }
        }
    }

    /// `GET admin/node`: this data node, its roles and Raft address, the
    /// groups it holds and leads, and where its record segments are
    /// (task 17, Requirement 14.3).
    [[nodiscard]] auto node_view() const -> boost::json::object {
        boost::json::object o;
        o["node"] = kythira::host_node_id_text(_opt._node_id);
        o["roles"] = _opt._roles.to_string();
        boost::json::array groups;
        std::size_t led = 0;
        for (const auto& g : _raft->group_ids()) {
            groups.emplace_back(g);
            if (auto* n = _raft->group_node(g); n != nullptr && n->is_leader()) {
                ++led;
            }
        }
        o["groups"] = std::move(groups);
        o["groups_led"] = led;
        {
            const std::scoped_lock lock(_store_mu);
            o["segments"] = _remote != nullptr
                                ? "volume " + _remote->volume() + " on segment node " + _volume_node
                                : std::string("local");
            o["volume_reachable"] =
                _remote == nullptr || _volume_reachable.load(std::memory_order_acquire);
        }
        const auto h = health();
        o["healthy"] = h.healthy;
        if (!h.healthy) {
            o["detail"] = h.detail;
        }
        return o;
    }

    /// `GET admin/cluster`: every data node's `node_view` (this one and
    /// each peer that answers), the segment layer with each segment node's
    /// room, and the catalog's volume assignments (Requirement 14.3).
    /// Gateways and front ends without data are not listed: data nodes do
    /// not know them until the layer membership group runs in the nodes
    /// (task 11).
    [[nodiscard]] auto cluster_view() const -> boost::json::object {
        boost::json::array nodes;
        nodes.emplace_back(node_view());
        for (const auto& gw : other_data_gateways()) {
            const auto res = kinesis::admin_request(*_admin_peers, _opt._forward_secret, gw,
                                                    boost::beast::http::verb::get, "node");
            boost::system::error_code ec;
            auto v = res && res->_status == 200 ? boost::json::parse(res->_body, ec)
                                                : boost::json::value{};
            if (!res || res->_status != 200 || ec || !v.is_object()) {
                nodes.emplace_back(boost::json::object{{"gateway", gw}, {"unreachable", true}});
                continue;
            }
            v.as_object()["gateway"] = gw;
            nodes.push_back(std::move(v));
        }
        boost::json::array segments;
        for (const auto& n : _opt._segment_nodes) {
            boost::json::object e{{"node", n._id}, {"endpoint", n._endpoint}};
            if (!n._placement_group.empty()) {
                e["placement_group"] = n._placement_group;
            }
            const auto space = kythira::remote_segment_store::probe_space(
                kinesis::make_volume_transport(*_peers, _opt._forward_secret, n._endpoint));
            e["reachable"] = space.has_value();
            if (space) {
                e["capacity_bytes"] = space->first;
                e["available_bytes"] = space->second;
            }
            segments.push_back(std::move(e));
        }
        boost::json::array volumes;
        if (_keeper) {
            for (const auto& a : _keeper->assignments()) {
                volumes.emplace_back(boost::json::object{{"replica", a._replica},
                                                         {"segment_node", a._segment_node},
                                                         {"volume", a._volume},
                                                         {"epoch", a._epoch}});
            }
        }
        // Every layer's members as the membership group lists them (task
        // 11): gateways and front ends too, with their drain state and load.
        boost::json::array members;
        for (const auto& m : member_list()) {
            members.push_back(kythira::layers::layer_membership_core::member_to_json(m));
        }
        return boost::json::object{{"nodes", std::move(nodes)},
                                   {"segment_nodes", std::move(segments)},
                                   {"volumes", std::move(volumes)},
                                   {"members", std::move(members)}};
    }

    /// `GET admin/volume`: where this node's record segments are, what its
    /// catalog replica says about every replica's volume, and whether the
    /// volume answers. The container test of a replacement (task 10) reads
    /// it to find a volume's segment node and to see the move land.
    auto volume_route(const https::request& req) -> https::response {
        const auto json = [&req](unsigned status, std::string body) {
            return kinesis::gateway_detail::reply(req, status, std::move(body), "application/json");
        };
        if (req.method() != boost::beast::http::verb::get) {
            return json(405, R"({"message":"GET only"})");
        }
        const auto record = [](const kythira::volume_assignment& a) {
            return boost::json::object{{"replica", a._replica},
                                       {"segment_node", a._segment_node},
                                       {"volume", a._volume},
                                       {"epoch", a._epoch}};
        };
        boost::json::object o;
        o["node"] = kythira::host_node_id_text(_opt._node_id);
        {
            const std::scoped_lock lock(_store_mu);
            o["opened"] = _opened ? boost::json::value(record(*_opened)) : nullptr;
            o["on_volume"] = _remote != nullptr;
            o["reachable"] =
                _remote == nullptr || _volume_reachable.load(std::memory_order_acquire);
        }
        {
            const std::scoped_lock lock(_moved_mu);
            o["moved"] = _volume_moved;
        }
        boost::json::array catalog;
        if (_keeper) {
            for (const auto& a : _keeper->assignments()) {
                catalog.emplace_back(record(a));
            }
        }
        o["catalog"] = std::move(catalog);
        std::size_t led = 0;
        for (const auto& g : _raft->group_ids()) {
            if (auto* n = _raft->group_node(g); n != nullptr && n->is_leader()) {
                ++led;
            }
        }
        o["groups_led"] = led;
        return json(200, boost::json::serialize(o));
    }

    auto store_move_route(const https::request& req) -> https::response {
        const auto json = [&req](unsigned status, std::string body) {
            return kinesis::gateway_detail::reply(req, status, std::move(body), "application/json");
        };
        if (req.method() == boost::beast::http::verb::get) {
            const std::scoped_lock lock(_move_mu);
            return json(200,
                        _move_status.empty() ? std::string(R"({"state":"none"})") : _move_status);
        }
        std::string why;
        auto r = kinesis::parse_store_move_request(req.body(), why);
        if (!r) {
            return json(400, boost::json::serialize(boost::json::object{{"message", why}}));
        }
        if (!_keeper) {
            return json(409, R"({"message":"no segment layer: set KINESIS_SEGMENT_NODES"})");
        }
        {
            const std::scoped_lock lock(_store_mu);
            const bool local = _remote == nullptr;
            if (local && r->_to == kinesis::store_move_request::destination::local) {
                return json(409, R"({"message":"the segments are already local"})");
            }
            if (!local && r->_to == kinesis::store_move_request::destination::volume &&
                (r->_segment_node.empty() || r->_segment_node == _volume_node)) {
                return json(409, R"({"message":"the segments are already on that volume"})");
            }
        }
        if (_moving.exchange(true)) {
            return json(409, R"({"message":"a store move is running"})");
        }
        if (_move_thread.joinable()) {
            _move_thread.join();
        }
        {
            const std::scoped_lock lock(_move_mu);
            _move_status = R"({"state":"running"})";
        }
        _move_thread = std::thread([this, request = *r] {
            run_store_move(request);
            _moving.store(false);
        });
        return json(202, R"({"started":true})");
    }

    /// The in-place store move (Requirement 11.5): copy, fence, switch, then
    /// the record through the catalog. The record is saved locally under
    /// the fence, so a crash after the switch reopens the new store, and
    /// the volume keeper publishes a saved record the catalog lacks.
    void run_store_move(const kinesis::store_move_request& r) {
        const auto self = kythira::host_node_id_text(_opt._node_id);
        boost::json::object status;
        try {
            const auto current = kythira::assignment_of(_keeper->assignments(), self);
            const std::uint64_t epoch = current ? current->_epoch : 0;
            kythira::volume_assignment next{._replica = self, ._epoch = epoch + 1};
            std::unique_ptr<kythira::segment_store> target;
            kythira::remote_segment_store* target_remote = nullptr;
            std::string target_node;
            // Raised at the switch: from then on the target's silences mark
            // the volume unreachable.
            auto target_watched = std::make_shared<std::atomic<bool>>(false);
            if (r._to == kinesis::store_move_request::destination::local) {
                next._segment_node = std::string(kinesis::k_local_store);
                next._volume = std::string(kinesis::k_local_store);
                target = open_local_store();
            } else {
                target_node = r._segment_node;
                if (target_node.empty()) {
                    const auto placed = kythira::assignment_of(volume_assignments(_opt), self);
                    if (!placed) {
                        throw std::invalid_argument("no segment node is placed for this node");
                    }
                    target_node = placed->_segment_node;
                }
                next._segment_node = target_node;
                next._volume = kythira::volume_id_for("kinesis", self);
                auto remote = open_volume_store(next, k_volume_wait, target_watched);
                target_remote = remote.get();
                target = std::move(remote);
            }
            kythira::segment_store_move_options options;
            if (r._max_fence_bytes != 0) {
                options._max_fence_bytes = r._max_fence_bytes;
            }
            auto [report, old] = _movable->move_to(
                std::move(target), options,
                [&](kythira::segment_store&, kythira::segment_store&) { save_assignment(next); });
            {
                // The old volume stops speaking for this replica as the
                // target starts to, so neither the target's silences while
                // it was opened and filled, nor dropping the old copy on a
                // dead segment node below, marks the node unhealthy. Not
                // under the fence: segment_space() holds `_store_mu` across
                // a call to the segment node, which would lengthen the
                // pause.
                const std::scoped_lock lock(_store_mu);
                _remote = target_remote;
                _volume_node = target_node;
                _opened = next;
                if (_watched) {
                    _watched->store(false, std::memory_order_release);
                }
                _watched = target_remote != nullptr ? target_watched : nullptr;
                if (_watched) {
                    _watched->store(true, std::memory_order_release);
                }
            }
            _volume_reachable.store(true, std::memory_order_release);
            const bool published = publish_assignment(next, epoch);
            // The old copy is no longer read by anything.
            for (const auto& stream : old->streams()) {
                old->drop_stream(stream);
            }
            status["state"] = "done";
            status["to"] = next._segment_node;
            status["epoch"] = next._epoch;
            status["published"] = published;
            status["rounds"] = report._rounds;
            status["fence_retries"] = report._fence_retries;
            status["sealed_segments"] = report._sealed_segments;
            status["sealed_bytes"] = report._sealed_bytes;
            status["prefix_bytes"] = report._prefix_bytes;
            status["fence_records"] = report._fence_records;
            status["fence_bytes"] = report._fence_bytes;
            status["fence_installs"] = report._fence_installs;
            status["pause_us"] = report._pause.count();
            log_info("kinesis migration: segment store moved to " + next._segment_node +
                     " at epoch " + std::to_string(next._epoch) + ", pause " +
                     std::to_string(report._pause.count()) + " us, fence " +
                     std::to_string(report._fence_bytes) + " bytes");
        } catch (const std::exception& e) {
            status["state"] = "refused";
            status["message"] = e.what();
            log_info(std::string("kinesis migration: store move refused: ") + e.what());
        }
        const std::scoped_lock lock(_move_mu);
        _move_status = boost::json::serialize(status);
    }

    void maintain() {
        auto next = std::chrono::steady_clock::now() + _opt._maintenance_interval;
        while (_maintaining.load(std::memory_order_acquire)) {
            if (std::chrono::steady_clock::now() < next) {
                std::this_thread::sleep_for(std::chrono::milliseconds{100});
                continue;
            }
            next = std::chrono::steady_clock::now() + _opt._maintenance_interval;
            keep_volumes();
            const auto st = _maintenance->run_once();
            const auto od = _on_demand->run_once(_cluster->now_ms());
            const auto ch = _channels->run_once();
            if (ch._objects + ch._dead_letters + ch._failures + ch._failed_channels > 0) {
                log_info("kinesis channels: objects=" + std::to_string(ch._objects) +
                         " records=" + std::to_string(ch._records) +
                         " dead_letters=" + std::to_string(ch._dead_letters) +
                         " failures=" + std::to_string(ch._failures) +
                         " failed_channels=" + std::to_string(ch._failed_channels) +
                         (ch._last_failure.empty() ? std::string()
                                                   : " last_failure=" + ch._last_failure));
            }
            if (od._splits + od._failures > 0) {
                log_info("kinesis on-demand: hot=" + std::to_string(od._hot) + " splits=" +
                         std::to_string(od._splits) + " failures=" + std::to_string(od._failures));
            }
            // A create whose caller lost it between the catalog commit and
            // ACTIVE (a leader change mid-create) is finished here after
            // half a minute in CREATING.
            const auto created = _service->repair_creates(_cluster->now_ms(), 30000);
            if (created > 0) {
                log_info("kinesis maintenance: finished " + std::to_string(created) +
                         " interrupted create(s)");
            }
            // A reshard whose caller died after its transaction committed is
            // finished here once it has sat UPDATING for a minute.
            const auto repaired = _service->repair_reshards(_cluster->now_ms(), 60000);
            if (repaired > 0) {
                log_info("kinesis maintenance: completed " + std::to_string(repaired) +
                         " abandoned reshard(s)");
            }
            if (st._seals + st._trims + st._tiered + st._objects_deleted + st._evicted +
                    st._failures >
                0) {
                log_info("kinesis maintenance: seals=" + std::to_string(st._seals) + " trims=" +
                         std::to_string(st._trims) + " tiered=" + std::to_string(st._tiered) +
                         " objects_deleted=" + std::to_string(st._objects_deleted) + " evicted=" +
                         std::to_string(st._evicted) + " failures=" + std::to_string(st._failures));
            }
        }
    }

    void log_info(const std::string& message) {
        _logger->log(kythira::log_level::info, message, {});
    }
    void log_warning(const std::string& message) {
        _logger->log(kythira::log_level::warning, message, {});
    }

    bool _standalone;
    node_options _opt;
    std::optional<kythira::console_logger> _logger;
#ifdef KYTHIRA_KINESIS_GATEWAY_IAM
    std::unique_ptr<iam_auth> _iam;
#endif
    /// KINESIS_AUTH=iam|both in kythira_node beside the IAM module.
    bool _iam_in_process{false};
    std::shared_ptr<service_node::iam_evaluator> _iam_evaluator;
    pkcs11::uri _kms_token;
    std::shared_ptr<service_node::pkcs11_provider> _hsm_pkcs11;
    /// `KINESIS_KMS=kythira`: the co-located KMS's client, or one over
    /// HTTPS to a KMS on another cluster.
    std::shared_ptr<service_node::kms_endpoint> _kms_client;
    std::unique_ptr<authorizer_type> _authorizer;
    kinesis::kinesis_compat_profile _profile{};

    /// How long opening a volume waits for its segment node: at start, and
    /// for a store move's target. A store move once had ten seconds; the
    /// DynamoDB move with the same wait failed under rootless Podman with
    /// "volume ... is unreachable" (main run 48431705151, fixed in #1187):
    /// the move was the node's first call to that segment node, and while
    /// aardvark-dns forwards a dead name upstream it answers nothing for
    /// 30 s or more (bounded_resolver.hpp), so every try in ten seconds
    /// failed before reaching the segment node. The move runs on its own
    /// thread and the caller polls its status, so waiting longer costs
    /// nothing, and the target is not watched until the switch.
    static constexpr auto k_volume_wait = std::chrono::seconds{60};
    /// How often the driver checks for a lost volume to shed leadership.
    static constexpr auto k_shed_interval = std::chrono::seconds{1};

    std::unique_ptr<kythira::segment_store> _store;
    /// `_store` itself: every store call goes through it (task 13).
    kythira::movable_segment_store* _movable = nullptr;
    /// Guards `_remote`, `_volume_node` and `_opened`, which a store move
    /// changes while the node runs.
    mutable std::mutex _store_mu;
    /// The store underneath `_store` when it is a volume on a segment node.
    kythira::remote_segment_store* _remote = nullptr;
    std::string _volume_node;
    std::atomic<bool> _volume_reachable{true};
    /// Whether the volume in use is watched (under `_store_mu`); lowered
    /// when a store move leaves it.
    std::shared_ptr<std::atomic<bool>> _watched;
    /// The assignment `_store` was opened from (a volume only).
    std::optional<kythira::volume_assignment> _opened;
    std::unique_ptr<kinesis::volume_keeper<cluster_type>> _keeper;
    mutable std::mutex _moved_mu;
    /// Set once the catalog moved this node's volume.
    std::string _volume_moved;
    /// Data-layer API calls served, by kind and status (task 17).
    mutable std::mutex _data_api_mu;
    std::map<std::pair<std::string, unsigned>, std::uint64_t> _data_api_calls;
    /// Leadership transfers `shed_leadership` started, by group (driver
    /// thread only).
    std::map<std::uint64_t, typename raft_host::future_type> _shedding;
    std::mutex _space_mu;
    std::optional<std::pair<std::uint64_t, std::uint64_t>> _space;
    std::chrono::steady_clock::time_point _space_at{};
    /// The volumes this node holds for data nodes without `segments`.
    std::unique_ptr<kythira::segment_volume_service> _volumes;
    /// Set with KINESIS_LAYER_CLUSTER: who may call each internal route.
    std::shared_ptr<const kythira::layers::route_guard> _layer_guard;
    /// The listeners' certificate, polled on disk (`listener_tls_source`).
    std::shared_ptr<kythira::file_tls_material_source> _tls_files;
    std::unique_ptr<kinesis::peer_client> _peers;
    std::vector<std::string> _other_gateways;
    kythira::segment_store::fetch_transport _transport;
    std::unique_ptr<object_tier> _tier_owner;
    kinesis::tier_store _tier;
    kinesis::fetched_segments _fetched;
    kinesis::segment_fetcher _fetch;
    std::vector<kythira::host_node_id> _voters;
    std::size_t _groups = 0;
    /// Outside the founding voters: replicas come only from evacuations.
    bool _joining = false;

    // Live migration (task 13).
    std::function<void(const kythira::host_node_id&, const std::string&)> _raft_client;
    mutable std::mutex _gateways_mu;
    std::map<kythira::host_node_id, std::string> _gateways;
    std::map<kythira::host_node_id, kinesis::migration_target> _learned;
    std::unique_ptr<kinesis::peer_client> _admin_peers;
    std::atomic<bool> _moving{false};
    std::thread _move_thread;
    std::mutex _move_mu;
    std::string _move_status;

    std::unique_ptr<raft_host> _raft;
    /// The leader's write buckets (task 8): what a stream with the
    /// throttling switch on meets when this node proposes for it.
    kinesis::write_throttle _write_limits;
    /// The disk guard (Requirement 11.4) on the segment disk.
    std::unique_ptr<kinesis::disk_guard> _guard;
    std::unique_ptr<cluster_type> _cluster;
    std::unique_ptr<front_end_type> _front_end;
    std::unique_ptr<kinesis::kinesis_service<cluster_type>> _service;
    std::unique_ptr<gateway_type> _gateway;
    std::unique_ptr<kinesis::lease_api<cluster_type, authorizer_type>> _leases;
    std::unique_ptr<kinesis::local_data_access<cluster_type>> _local_data;
    /// A front end without data (task 7): the data layer over the API, and
    /// the service and Lease API over it.
    std::unique_ptr<kinesis::remote_data_access> _remote_data;
    std::unique_ptr<kinesis::kinesis_service<kinesis::data_access>> _remote_service;
    std::unique_ptr<kinesis::lease_api<kinesis::data_access, authorizer_type>> _remote_leases;
    std::shared_ptr<producer_type> _producer;
    /// Task 8: the front-end API this node serves gateways (with
    /// `front_end`), or the front ends it hands calls to (a gateway
    /// without), over their own client.
    std::unique_ptr<kinesis::front_end_server> _fe_server;
    std::unique_ptr<kinesis::peer_client> _fe_peers;
    std::shared_ptr<kinesis::remote_front_ends> _remote_fe;
    std::atomic<bool> _drained{false};
    std::unique_ptr<https::server> _server;
    std::unique_ptr<https::server> _internal_server;

    std::atomic<bool> _driving{false};
    std::thread _driver;
    std::unique_ptr<kinesis::stream_maintenance<cluster_type>> _maintenance;
    std::unique_ptr<channel_destinations> _channel_destinations;
    /// The key provider envelope-encrypted channels seal with (the one
    /// streams are encrypted at rest with).
    kinesis::key_provider _channel_kms;
    std::unique_ptr<kinesis::channel_delivery<cluster_type, kinesis::kinesis_service<cluster_type>>>
        _channels;
    std::unique_ptr<kinesis::on_demand_controller<cluster_type>> _on_demand;
    std::unique_ptr<migration_admin<raft_host>> _migration;
    std::atomic<bool> _maintaining{false};
    std::thread _maintainer;
    /// start_route_warmer: a front end without data keeps its routes and
    /// the data nodes' names fresh.
    static constexpr std::chrono::seconds k_route_warm_interval{30};
    std::mutex _warm_mu;
    std::condition_variable _warm_cv;
    bool _warming = false;
    std::thread _warmer;
    // ── the layer membership group (tasks 11 and 12) ──
    std::unique_ptr<membership_group> _member_group;
    std::unique_ptr<layer_capacity_runner> _capacity_runner;
    kinesis::membership::replica_hooks _member_hooks;
    std::unique_ptr<kinesis::membership::remote_group> _member_remote;
    std::unique_ptr<kinesis::membership::member_round> _member_round;
    std::mutex _member_mu;
    mutable std::mutex _member_seen_mu;
    std::vector<kythira::layers::layer_member> _member_seen;
    std::condition_variable _member_cv;
    bool _member_running = false;
    std::thread _member_thread;
    /// Whether this module installed the process's span sink.
    bool _tracing = false;
    std::atomic<bool> _started{false};
};

}  // namespace kythira::kinesis_node
