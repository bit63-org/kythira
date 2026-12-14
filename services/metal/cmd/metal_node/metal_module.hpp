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
/// Until the boot layer (task 5) gives boot nodes their own link to the
/// data layer, the boot role runs only beside the data role, and
/// gateway and front end only with data too; a split layout is refused at
/// start.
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
///   KYTHIRA_METAL_BMC_KMS_KEY       the KMS key BMC credentials are sealed with,
///                                   through the co-located KMS module [none:
///                                   credentials are refused]
///   KYTHIRA_METAL_BOOT_NODE_ID      this node's boot node id     [the node id]
///   KYTHIRA_METAL_SIMULATED_HOSTS   1: simulated hosts and the `simulated`
///                                   driver, in process (simulated_hosts.hpp) [0]
///   KYTHIRA_METAL_SERVICE_ENDPOINTS service=https://host:port of each owning
///                                   service's metal link (ec2, khold,
///                                   s3_storage; service_link.hpp), dialled
///                                   with the node's certificate and CA. A
///                                   service with none is simulated when
///                                   simulated hosts are on, else its joins
///                                   and drains wait                [none]
///   KYTHIRA_METAL_WORKFLOW_INTERVAL_MS  the leader's pass interval [1000]
///   KYTHIRA_METAL_STEP_DEADLINE_MS  a step's deadline            [1800000]
///   KYTHIRA_METAL_PROPOSE_TIMEOUT_MS    how long a proposal waits [5000]
/// and the Raft tuning module_tuning() maps under KYTHIRA_METAL_ in
/// kythira_node (the bare KYTHIRA_* names in metal_node).
///
/// Data directory: the node's metal/ in kythira_node, the node's own in
/// metal_node; the group's Raft log and snapshots are in raft/<group id>/.

#include <kythira/metal/metal_actions.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/metal_raft.hpp>
#include <kythira/metal/metal_roles.hpp>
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
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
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
    std::filesystem::path data_dir;
    std::string api_bind = "0.0.0.0";
    std::uint16_t api_port = 8470;
    std::string tls_cert;
    std::string tls_key;
    std::string tls_ca;
    bool plaintext = false;
    /// Each owning service's metal link (task 11).
    std::map<m::owning_service, std::string> service_endpoints;
    std::string static_keys_file;
    std::string partition = "aws";
    std::string region = "us-east-1";
    /// Each member's API URL, by node id text.
    std::map<std::string, std::string> peer_urls;
    std::string bmc_kms_key;
    std::string boot_node_id;
    bool simulated = false;
    std::chrono::milliseconds workflow_interval{1000};
    std::chrono::milliseconds step_deadline{std::int64_t{30} * 60 * 1000};
    std::chrono::milliseconds propose_timeout{5000};
    m::metal_raft_timing timing;
    kythira::log_level log_level = kythira::log_level::info;

    [[nodiscard]] auto has(m::role r) const -> bool { return roles.has(r); }
};

namespace module_detail {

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
        const auto p = sn::node_detail::parse_port(*v);
        if (!p) {
            throw std::invalid_argument("KYTHIRA_METAL_API_PORT: not a port: '" + *v + "'");
        }
        s.api_port = *p;
    }
    if (!s.plaintext) {
        s.tls_cert = env("KYTHIRA_METAL_TLS_CERT").value_or(node.tls_cert);
        s.tls_key = env("KYTHIRA_METAL_TLS_KEY").value_or(node.tls_key);
    }
    s.static_keys_file = get("KYTHIRA_METAL_STATIC_KEYS_FILE");
    s.partition = env("KYTHIRA_METAL_PARTITION").value_or(s.partition);
    s.region = env("KYTHIRA_METAL_REGION").value_or(s.region);
    s.bmc_kms_key = get("KYTHIRA_METAL_BMC_KMS_KEY");
    s.boot_node_id = env("KYTHIRA_METAL_BOOT_NODE_ID").value_or(node.node_id);
    s.tls_ca = node.tls_ca;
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
    std::map<std::string, std::string> urls;
    for (const auto& item : md::split_list(get("KYTHIRA_METAL_PEER_URLS"))) {
        const auto eq = item.find('=');
        if (eq == std::string::npos || eq == 0 || eq + 1 == item.size()) {
            throw std::invalid_argument("KYTHIRA_METAL_PEER_URLS: expected id=url, got '" + item +
                                        "'");
        }
        urls[item.substr(0, eq)] = item.substr(eq + 1);
    }
    const std::string scheme = s.plaintext ? "http://" : "https://";
    for (const auto& p : node.peers) {
        auto pid = kythira::parse_host_peer_node_id(p.id);
        if (!pid) {
            throw std::invalid_argument("KYTHIRA_NODE_PEERS: " + pid.error());
        }
        s.voters.push_back(*pid);
        const auto url = urls.find(p.id);
        const bool v6 = p.host.find(':') != std::string::npos;
        s.peer_urls[p.id] = url != urls.end() ? url->second
                                              : scheme + (v6 ? "[" + p.host + "]" : p.host) + ":" +
                                                    std::to_string(s.api_port);
    }
    if (s.voters.empty()) {
        s.voters.push_back(s.node_id);
    }

    // Until the boot layer (task 5), every layer runs beside the data layer.
    if (!s.has(m::data_role)) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_ROLES: every metal layer runs beside data until the boot layer "
            "(.kiro/specs/metal-host-lifecycle/ task 5) splits them");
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
    if (s.simulated && !s.has(m::boot_role)) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_SIMULATED_HOSTS needs the boot role: the simulated driver runs on the "
            "boot node");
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
    /// The KMS seals BMC credentials when a key is named.
    [[nodiscard]] auto starts_after() const -> std::vector<std::string> override {
        return _settings.bmc_kms_key.empty() ? std::vector<std::string>{}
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

    /// The registry group, voted by every member.
    void register_groups(Host& host, const sn::group_space& space) override {
        _group = space.to_host(m::registry_local_group);
        _raft = std::make_unique<raft_host>(m::metal_raft_config<types>(
            host.node_id(), typename types::network_client_type{host.client()},
            host.server_for(space), _settings.data_dir, _settings.timing, _settings.log_level));
        if (!_raft->has_group(_group)) {
            _raft->create_group(m::registry_group_descriptor(_group, _settings.voters));
        }
        auto* node = _raft->group_node(_group);
        if (node == nullptr) {
            throw std::runtime_error("metal: the registry group did not open on this node");
        }
        _registry = std::make_unique<registry_type>(*node, _settings.propose_timeout);
        m::workflow_config wc;
        wc.step_deadline_ms = _settings.step_deadline.count();
        wc.actor = "workflow@" + kythira::host_node_id_text(_settings.node_id);
        _engine = std::make_unique<m::workflow_engine>(*_registry, wc);
        if (_settings.has(m::boot_role)) {
            m::boot_agent::driver_lookup drivers = [](const m::host_record&) -> m::host_power* {
                return nullptr;  // Redfish, IPMI and helm arrive with their tasks
            };
            if (_settings.simulated) {
                _fleet = std::make_unique<m::simulated_fleet>();
                _drivers = std::make_unique<m::simulated_drivers>(*_fleet);
                _environment = std::make_unique<m::simulated_environment>(*_fleet, *_registry);
                drivers = _drivers->lookup();
            }
            _agent = std::make_unique<m::boot_agent>(_settings.boot_node_id, *_registry,
                                                     std::move(drivers));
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
    }

    void start(sn::module_registry& registry) override {
        if (!_settings.bmc_kms_key.empty()) {
            _kms = registry.lookup<sn::kms_endpoint>(std::string(sn::interface_names::kms_client));
            if (!_kms) {
                throw std::invalid_argument(
                    "KYTHIRA_METAL_BMC_KMS_KEY: no KMS module on this node publishes a client");
            }
            _sealer = std::make_unique<m::kms_credential_sealer>(*_kms, _settings.bmc_kms_key);
        }
        _raft->start();
        _raft_running = true;
        _driving = true;
        _driver = std::thread([this] { drive(); });
        _working = true;
        _worker = std::thread([this] { work(); });
        if (_settings.has(m::gateway_role)) {
            _api = std::make_unique<api_type>(
                *_authorizer, *_registry, _sealer.get(),
                m::metal_api_config{.partition = _settings.partition, .region = _settings.region});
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
        std::cout << "metal " << kythira::host_node_id_text(_settings.node_id)
                  << " ready: roles=" << m::metal_role_names(_settings.roles) << " group=" << _group
                  << " members=" << _settings.voters.size()
                  << " api=" << (_server ? std::to_string(_server->port()) : "off")
                  << " simulated=" << (_settings.simulated ? "on" : "off") << std::endl;
    }

    void drain() override {
        if (_server) {
            _server->stop();
        }
    }

    void stop() override {
        _started = false;
        drain();
        stop_worker();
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
    [[nodiscard]] auto registry() -> m::registry_access& { return *_registry; }
    /// The simulated hosts, when on (tests make them fail).
    [[nodiscard]] auto environment() -> m::simulated_environment* { return _environment.get(); }
    [[nodiscard]] auto fleet() -> m::simulated_fleet* { return _fleet.get(); }
    /// The simulated owning services, beside simulated hosts.
    [[nodiscard]] auto services() -> m::simulated_services* { return _simulated_services.get(); }

private:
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
        if (!_registry->leads()) {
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
    auto work() -> void {
        std::unique_lock lock(_work_mutex);
        while (!_work_cv.wait_for(lock, _settings.workflow_interval,
                                  [this] { return !_working.load(); })) {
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
                if (_agent) {
                    (void)_agent->tick(now);
                }
                if (_environment) {
                    (void)_environment->tick(now);
                }
                (void)_service_agent->tick(now);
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
    std::uint64_t _group = 0;
    std::unique_ptr<raft_host> _raft;
    std::unique_ptr<registry_type> _registry;
    std::unique_ptr<m::workflow_engine> _engine;
    std::unique_ptr<m::simulated_fleet> _fleet;
    std::unique_ptr<m::simulated_drivers> _drivers;
    std::unique_ptr<m::simulated_environment> _environment;
    std::unique_ptr<m::boot_agent> _agent;
    std::unique_ptr<kythira::mtls::client> _link_client;
    std::map<m::owning_service, std::unique_ptr<m::remote_host_service>> _links;
    std::unique_ptr<m::simulated_services> _simulated_services;
    std::unique_ptr<m::service_agent> _service_agent;
    std::unique_ptr<api_type> _api;
    std::unique_ptr<kythira::https::server> _server;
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
