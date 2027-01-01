// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The khold module (.kiro/specs/khold-block-service/ task 13;
// Requirements 1.2, 2.2, 6.3, 14.1, 16.1-16.3): khold_node, and the
// `khold` service of kythira_node, over the node's Raft transport.
//
// The module runs one node::Server (server.hpp) on a multi_raft host in
// khold's group space, and around it:
//
//   - the file contract with antikythera's ak-khold role: signed layouts
//     taken from KYTHIRA_KHOLD_LAYOUT_DIR every KYTHIRA_KHOLD_LAYOUT_SCAN_MS,
//     reports written to KYTHIRA_KHOLD_REPORT_DIR (file_contract.hpp);
//   - snapshot ops (task 27f): signed VolumeOp files taken from
//     KYTHIRA_KHOLD_OP_DIR every KYTHIRA_KHOLD_OP_SCAN_MS (OpInbox), and
//     the object stores snapshot columns go to, KYTHIRA_KHOLD_SNAPSHOT_STORES
//     (ID=FILE,..., snapshot_stores.hpp; without it uploads answer
//     unsupported; restores read their snapshot or image sources from the
//     same stores). Ops are scanned on their own, shorter period: a cut
//     holds the group's acknowledgements from prepare until commit, so
//     every millisecond an op waits in the directory is write latency;
//   - the hold v2 listener (hold_listener.hpp) on KYTHIRA_KHOLD_BIND and
//     KYTHIRA_KHOLD_PORT, on every node: initiators reach the leaders of a
//     co-located layout there, and gateways the members of a split one;
//   - for the `gateway` role, the forward link (forward_link.hpp): in a
//     layout that names this node as a gateway, parts for groups it does
//     not host go to their leaders (task 14);
//   - for the `data` role, the peer service (peer_https.hpp) on KYTHIRA_KHOLD_PORT +
//     KYTHIRA_KHOLD_PEER_PORT_OFFSET, and the peer link dialling other
//     members at their layout port plus the same offset;
//   - Raft: a member's URL is its layout endpoint at this node's Raft port
//     (KYTHIRA_NODE_RAFT_PORT; every khold node of a cluster uses the same
//     one) unless KYTHIRA_NODE_PEERS names it. With
//     KYTHIRA_KHOLD_RAFT_MEMBERS_ONLY (the default when khold is the only
//     service), a Raft request is accepted only when the client
//     certificate names the server the request claims to come from and
//     that server is a member of a group this node hosts. Co-located with
//     other services the listener is shared, so this stays off.
//
// The node id is the server id (a numeric KYTHIRA_NODE_ID, as the
// controller's layouts name servers). Group Raft configuration: the read
// lease on, the all-in-sync commit rule, the member deadline and election
// timings from KYTHIRA_KHOLD_* (defaults: a layout's), and a short
// InstallSnapshot timeout so a lost reply does not stall a rebuild.

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>
#include <kythira/khold/node/ed25519.hpp>
#include <kythira/khold/node/file_contract.hpp>
#include <kythira/khold/node/forward_link.hpp>
#include <kythira/khold/node/hold_listener.hpp>
#include <kythira/khold/node/peer_https.hpp>
#include <kythira/khold/node/server.hpp>
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
#include <kythira/khold/node/hydration_source.hpp>
#include <kythira/khold/node/snapshot_stores.hpp>
#endif
#include <kythira/khold/node/tls_identity.hpp>
#include <kythira/khold/stripe_group.hpp>

#include <raft/append_sink.hpp>
#include <raft/binary_file_persistence.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/host_node_id.hpp>
#include <raft/json_serializer.hpp>
#include <raft/membership.hpp>
#include <raft/metrics.hpp>
#include <raft/module_registry.hpp>
#include <raft/multi_raft.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/node_core.hpp>
#include <raft/service_module.hpp>

#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stop_token>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::khold_node {

namespace kh = kythira::khold;
namespace kn = kythira::khold::node;
namespace sn = kythira::service_node;

// Bumped by khold_node's main on SIGHUP: the modules re-read their TLS
// files on their next layout scan (ak-khold installed a new certificate).
inline std::atomic<std::uint64_t> tls_reloads{0};

using log_engine_type =
    kythira::binary_file_persistence_engine<kythira::host_node_id, std::uint64_t, std::uint64_t>;
using sink_type = kh::StripeGroupSink<typename log_engine_type::log_entry_t>;

// khold's multi_raft types on a node whose transport is `Host`'s.
template<typename Host> struct module_host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = kythira::host_node_id;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    // Not used by the host: the wire is the node's transport's.
    using serializer_type = kythira::json_rpc_serializer<std::vector<std::byte>>;

    using network_client_type =
        kythira::transport_client_handle<typename Host::client_type, node_id_type>;
    using network_server_type = typename Host::view_type;

    using persistence_engine_type = kythira::append_sink_persistence<log_engine_type, sink_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = kh::StripeGroupStateMachine;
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

struct khold_options {
    bool gateway{true};
    bool data{true};
    std::vector<std::filesystem::path> drives;  // default: <data dir>/drive0
    std::filesystem::path layout_dir;           // default: <data dir>/layouts
    std::filesystem::path report_dir;           // default: <data dir>/reports
    std::filesystem::path op_dir;               // default: <data dir>/ops
    std::vector<std::pair<std::uint32_t, std::filesystem::path>> snapshot_stores;
    std::vector<std::pair<std::uint16_t, std::string>> controller_keys;  // id, hex
    std::string bind{"::"};
    std::uint16_t port{7460};
    std::uint16_t peer_port_offset{1};
    std::optional<bool> raft_members_only;
    std::chrono::milliseconds layout_scan{std::chrono::milliseconds{200}};
    std::chrono::milliseconds op_scan{std::chrono::milliseconds{10}};
    std::chrono::milliseconds election_min{std::chrono::milliseconds{1000}};
    std::chrono::milliseconds election_max{std::chrono::milliseconds{2000}};
    std::chrono::milliseconds heartbeat{std::chrono::milliseconds{100}};
    std::chrono::milliseconds member_deadline{std::chrono::milliseconds{1000}};
    std::chrono::milliseconds rpc_timeout{std::chrono::milliseconds{500}};
    std::chrono::milliseconds clone_cut_timeout{std::chrono::milliseconds{100}};
    // Batches a group leader keeps in flight to each follower (pipelined
    // replication, raft_configuration::max_appends_in_flight); 1 turns it off.
    std::size_t appends_in_flight{2};
    bool scrub{true};
    kythira::log_level log_level{kythira::log_level::warning};
};

[[nodiscard]] inline auto usage_text() -> std::string_view {
    return "  KYTHIRA_KHOLD_ROLES              gateway,data                     [gateway,data]\n"
           "  KYTHIRA_KHOLD_DRIVES             drive directories, by layout index [DATA/drive0]\n"
           "  KYTHIRA_KHOLD_LAYOUT_DIR         signed layouts from ak-khold     [DATA/layouts]\n"
           "  KYTHIRA_KHOLD_REPORT_DIR         reports for ak-khold             [DATA/reports]\n"
           "  KYTHIRA_KHOLD_OP_DIR             signed snapshot ops from ak-khold [DATA/ops]\n"
           "  KYTHIRA_KHOLD_OP_SCAN_MS         op directory scan period         [10]\n"
           "  KYTHIRA_KHOLD_SNAPSHOT_STORES    ID=FILE,... snapshot object stores\n"
           "  KYTHIRA_KHOLD_CONTROLLER_KEYS    ID:HEX,... controller Ed25519 public keys\n"
           "  KYTHIRA_KHOLD_BIND, _PORT        hold wire v2 listener            [::, 7460]\n"
           "  KYTHIRA_KHOLD_PEER_PORT_OFFSET   peer service at PORT + this      [1]\n"
           "  KYTHIRA_KHOLD_RAFT_MEMBERS_ONLY  Raft only from layout members    [standalone: 1]\n"
           "  KYTHIRA_KHOLD_LAYOUT_SCAN_MS     layout directory scan period     [200]\n"
           "  KYTHIRA_KHOLD_ELECTION_MIN_MS, _ELECTION_MAX_MS, _HEARTBEAT_MS,\n"
           "  KYTHIRA_KHOLD_MEMBER_DEADLINE_MS, _RPC_TIMEOUT_MS  group Raft timings\n"
           "  KYTHIRA_KHOLD_CLONE_CUT_TIMEOUT_MS  a clone cut's prepare hold      [100]\n"
           "  KYTHIRA_KHOLD_APPENDS_IN_FLIGHT  batches in flight per follower   [2]\n"
           "  KYTHIRA_KHOLD_SCRUB              scrub replicas (0 to turn off)   [1]\n";
}

namespace detail {

inline auto split(std::string_view s, char sep) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::size_t at = 0;
    while (at <= s.size()) {
        const auto next = s.find(sep, at);
        const auto part = s.substr(at, next == std::string_view::npos ? s.size() - at : next - at);
        if (!part.empty()) {
            out.emplace_back(part);
        }
        if (next == std::string_view::npos) {
            break;
        }
        at = next + 1;
    }
    return out;
}

template<typename T> auto number(std::string_view name, std::string_view text) -> T {
    T v{};
    const auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (ec != std::errc{} || p != text.data() + text.size()) {
        throw std::invalid_argument(std::string(name) + ": '" + std::string(text) +
                                    "' is not a number");
    }
    return v;
}

inline auto flag(std::string_view name, std::string_view text) -> bool {
    if (text == "1" || text == "true" || text == "yes" || text == "on") {
        return true;
    }
    if (text == "0" || text == "false" || text == "no" || text == "off") {
        return false;
    }
    throw std::invalid_argument(std::string(name) + ": '" + std::string(text) +
                                "' is not a boolean");
}

}  // namespace detail

[[nodiscard]] inline auto options_from_env(const sn::env_lookup& env) -> khold_options {
    khold_options o;
    auto ms = [&](const char* name, std::chrono::milliseconds& out) {
        if (const auto v = env(name)) {
            out = std::chrono::milliseconds{detail::number<std::uint32_t>(name, *v)};
        }
    };
    if (const auto v = env("KYTHIRA_KHOLD_ROLES")) {
        o.gateway = false;
        o.data = false;
        for (const auto& r : detail::split(*v, ',')) {
            if (r == "gateway") {
                o.gateway = true;
            } else if (r == "data") {
                o.data = true;
            } else {
                throw std::invalid_argument("KYTHIRA_KHOLD_ROLES: unknown role '" + r + "'");
            }
        }
    }
    if (!o.data && !o.gateway) {
        throw std::invalid_argument("KYTHIRA_KHOLD_ROLES: name gateway, data or both");
    }
    if (const auto v = env("KYTHIRA_KHOLD_DRIVES")) {
        for (const auto& d : detail::split(*v, ',')) {
            o.drives.emplace_back(d);
        }
    }
    if (const auto v = env("KYTHIRA_KHOLD_LAYOUT_DIR")) {
        o.layout_dir = *v;
    }
    if (const auto v = env("KYTHIRA_KHOLD_REPORT_DIR")) {
        o.report_dir = *v;
    }
    if (const auto v = env("KYTHIRA_KHOLD_OP_DIR")) {
        o.op_dir = *v;
    }
    if (const auto v = env("KYTHIRA_KHOLD_SNAPSHOT_STORES")) {
        for (const auto& item : detail::split(*v, ',')) {
            const auto eq = item.find('=');
            if (eq == std::string::npos || eq + 1 == item.size()) {
                throw std::invalid_argument("KYTHIRA_KHOLD_SNAPSHOT_STORES: '" + item +
                                            "' is not ID=FILE");
            }
            o.snapshot_stores.emplace_back(
                detail::number<std::uint32_t>("KYTHIRA_KHOLD_SNAPSHOT_STORES",
                                              std::string_view(item).substr(0, eq)),
                item.substr(eq + 1));
        }
    }
    if (const auto v = env("KYTHIRA_KHOLD_CONTROLLER_KEYS")) {
        for (const auto& item : detail::split(*v, ',')) {
            const auto colon = item.find(':');
            if (colon == std::string::npos) {
                throw std::invalid_argument("KYTHIRA_KHOLD_CONTROLLER_KEYS: '" + item +
                                            "' is not ID:HEX");
            }
            o.controller_keys.emplace_back(
                detail::number<std::uint16_t>("KYTHIRA_KHOLD_CONTROLLER_KEYS",
                                              std::string_view(item).substr(0, colon)),
                item.substr(colon + 1));
        }
    }
    if (const auto v = env("KYTHIRA_KHOLD_BIND")) {
        o.bind = *v;
    }
    if (const auto v = env("KYTHIRA_KHOLD_PORT")) {
        o.port = detail::number<std::uint16_t>("KYTHIRA_KHOLD_PORT", *v);
    }
    if (const auto v = env("KYTHIRA_KHOLD_PEER_PORT_OFFSET")) {
        o.peer_port_offset = detail::number<std::uint16_t>("KYTHIRA_KHOLD_PEER_PORT_OFFSET", *v);
    }
    if (const auto v = env("KYTHIRA_KHOLD_RAFT_MEMBERS_ONLY")) {
        o.raft_members_only = detail::flag("KYTHIRA_KHOLD_RAFT_MEMBERS_ONLY", *v);
    }
    if (const auto v = env("KYTHIRA_KHOLD_SCRUB")) {
        o.scrub = detail::flag("KYTHIRA_KHOLD_SCRUB", *v);
    }
    ms("KYTHIRA_KHOLD_LAYOUT_SCAN_MS", o.layout_scan);
    ms("KYTHIRA_KHOLD_OP_SCAN_MS", o.op_scan);
    ms("KYTHIRA_KHOLD_ELECTION_MIN_MS", o.election_min);
    ms("KYTHIRA_KHOLD_ELECTION_MAX_MS", o.election_max);
    ms("KYTHIRA_KHOLD_HEARTBEAT_MS", o.heartbeat);
    ms("KYTHIRA_KHOLD_MEMBER_DEADLINE_MS", o.member_deadline);
    ms("KYTHIRA_KHOLD_RPC_TIMEOUT_MS", o.rpc_timeout);
    ms("KYTHIRA_KHOLD_CLONE_CUT_TIMEOUT_MS", o.clone_cut_timeout);
    if (const auto v = env("KYTHIRA_KHOLD_APPENDS_IN_FLIGHT")) {
        o.appends_in_flight = detail::number<std::size_t>("KYTHIRA_KHOLD_APPENDS_IN_FLIGHT", *v);
        if (o.appends_in_flight == 0) {
            throw std::invalid_argument("KYTHIRA_KHOLD_APPENDS_IN_FLIGHT must be at least 1");
        }
    }
    if (o.election_max <= o.election_min) {
        throw std::invalid_argument(
            "KYTHIRA_KHOLD_ELECTION_MAX_MS must exceed KYTHIRA_KHOLD_ELECTION_MIN_MS");
    }
    return o;
}

// The listener's connections, into the server's sessions.
template<typename Server> class server_sink final : public kn::SessionSink {
public:
    explicit server_sink(Server& s) : _s{&s} {}
    auto open(std::uint64_t conn, std::uint64_t peer, Send send) -> void override {
        _s->session_open(conn, peer, std::move(send));
    }
    auto frame(std::uint64_t conn, std::vector<std::byte> f, std::function<void()> fail)
        -> void override {
        _s->session_frame(conn, std::move(f), std::move(fail));
    }
    auto close(std::uint64_t conn) -> void override { _s->session_close(conn); }

private:
    Server* _s;
};

template<typename Host> class khold_module final : public sn::service_module<Host> {
public:
    using types = module_host_types<Host>;
    using server_type = kn::Server<types>;
    using raft_config = typename server_type::raft_config;

    khold_module() = default;
    khold_module(const khold_module&) = delete;
    auto operator=(const khold_module&) -> khold_module& = delete;
    khold_module(khold_module&&) = delete;
    auto operator=(khold_module&&) -> khold_module& = delete;
    ~khold_module() override { stop(); }

    [[nodiscard]] auto name() const -> std::string_view override { return "khold"; }
    [[nodiscard]] auto number() const -> std::uint8_t override { return sn::module_numbers::khold; }
    [[nodiscard]] auto env_prefix() const -> std::string_view override { return "KYTHIRA_KHOLD_"; }

    [[nodiscard]] auto configure(const sn::env_lookup& env) -> std::optional<std::string> override {
        try {
            _opt = options_from_env(env);
            if (!_opt.raft_members_only) {
                const auto services = env("KYTHIRA_SERVICES");
                _opt.raft_members_only =
                    !services || sn::split_services(*services) == std::vector<std::string>{"khold"};
            }
            for (const auto& [id, hex] : _opt.controller_keys) {
                const auto key = kn::parse_key_hex(hex);
                if (!key || !_keys.add(id, *key)) {
                    return "KYTHIRA_KHOLD_CONTROLLER_KEYS: key " + std::to_string(id) +
                           " is not 64 hex digits of an Ed25519 public key";
                }
            }
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
            for (const auto& [id, file] : _opt.snapshot_stores) {
                auto s = kn::load_snapshot_store(file);
                if (!s) {
                    return "KYTHIRA_KHOLD_SNAPSHOT_STORES: " + s.error();
                }
                if (!_stores.add(id, std::move(*s))) {
                    return "KYTHIRA_KHOLD_SNAPSHOT_STORES: store " + std::to_string(id) +
                           " is named twice";
                }
            }
#else
            if (!_opt.snapshot_stores.empty()) {
                return std::string(
                    "KYTHIRA_KHOLD_SNAPSHOT_STORES: this khold_node was built without the "
                    "object store client");
            }
#endif
            if (_keys.size() == 0) {
                return std::string(
                    "khold: KYTHIRA_KHOLD_CONTROLLER_KEYS names no key; no layout "
                    "could ever be accepted");
            }
        } catch (const std::exception& e) {
            return std::string(e.what());
        }
        return std::nullopt;
    }

    void register_groups(Host& host, const sn::group_space& space) override {
        const auto& node = host.config();
        _data_dir = host.data_dir(*this);
#if defined(KYTHIRA_NODE_ID_TEXT)
        _server_id = detail::number<std::uint64_t>("KYTHIRA_NODE_ID", host.node_id());
#else
        _server_id = host.node_id();
#endif
        if (_server_id == 0) {
            throw std::invalid_argument("khold: KYTHIRA_NODE_ID must be the server id, not 0");
        }
        if (_opt.drives.empty()) {
            _opt.drives.push_back(_data_dir / "drive0");
        }
        if (_opt.layout_dir.empty()) {
            _opt.layout_dir = _data_dir / "layouts";
        }
        if (_opt.report_dir.empty()) {
            _opt.report_dir = _data_dir / "reports";
        }
        if (_opt.op_dir.empty()) {
            _opt.op_dir = _data_dir / "ops";
        }
        for (const auto& d : _opt.drives) {
            std::filesystem::create_directories(d);
        }
        for (const auto* sub : {"raft", "state", "snapshots"}) {
            std::filesystem::create_directories(_data_dir / sub);
        }
        std::filesystem::create_directories(_opt.layout_dir);
        std::filesystem::create_directories(_opt.report_dir);
        std::filesystem::create_directories(_opt.op_dir);
        _plaintext = node.insecure_plaintext;
        _raft_port = node.raft_port;
        _client = &host.client();
        for (const auto& p : node.peers) {
            _static_peers.insert(p.id);
        }

        _inbox = std::make_unique<kn::LayoutInbox>(_opt.layout_dir, _server_id, _keys);
        _outbox = std::make_unique<kn::ReportOutbox>(_opt.report_dir, _server_id);
        _op_inbox = std::make_unique<kn::OpInbox>(_opt.op_dir, _server_id, _keys);

        kn::HttpsPeerOptions po;
        po.client.cert_path = node.tls_cert;
        po.client.key_path = node.tls_key;
        po.client.ca_path = node.tls_ca;
        po.client.plaintext = node.insecure_plaintext;
        po.client.timeout = std::chrono::milliseconds{3000};
        po.port_offset = _opt.peer_port_offset;
        auto peers = std::make_shared<kn::HttpsPeerLink>(po);

        kn::ServerOptions<log_engine_type> so;
        so.server_id = _server_id;
        so.drives = _opt.drives;
        so.clone_cut_timeout = _opt.clone_cut_timeout;
        so.state_dir = _data_dir / "state";
        so.files = std::make_shared<kh::PosixFileLayer>();
        so.space = space;
        const auto raft_dir = _data_dir / "raft";
        so.log_factory = [raft_dir](std::uint64_t group) {
            return log_engine_type{raft_dir / kn::group_dir_name(group)};
        };
        so.log_remove = [raft_dir](std::uint64_t group) {
            std::error_code ec;
            std::filesystem::remove_all(raft_dir / kn::group_dir_name(group), ec);
        };
        so.peers = std::move(peers);
        so.data_role = _opt.data;
        so.gateway_role = _opt.gateway;
        if (_opt.gateway) {
            // Split layouts (task 14): parts for groups this node does not
            // host go to their leaders over internal gateway sessions.
            kn::ForwardLinkOptions fo;
            fo.cert_path = node.tls_cert;
            fo.key_path = node.tls_key;
            fo.ca_path = node.tls_ca;
            fo.plaintext = node.insecure_plaintext;
            _forward_link = std::make_shared<kn::ForwardLink>(fo);
            so.forward = _forward_link->forward();
        }
        if (!_opt.scrub) {
            so.scrub.reset();
        }
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
        if (_stores.size() != 0) {
            so.upload = [this](std::uint32_t store, kh::ColumnUploadJob job,
                               const kh::ReadFrozen& read,
                               const std::function<void(const kh::UploadProgress&)>& progress,
                               std::stop_token stop) {
                return _stores.upload(store, std::move(job), read, progress, stop);
            };
            // Restores from snapshots and images read their source from
            // the same stores (task 28d); clones read from the source's
            // servers instead, which the server handles itself.
            _sources = std::make_unique<kn::HydrationSources>(
                [this](std::uint32_t id) -> std::optional<kn::HydrationSources::Store> {
                    const auto* s = _stores.find(id);
                    if (s == nullptr) {
                        return std::nullopt;
                    }
                    return kn::HydrationSources::Store{.store = s->store.get(),
                                                       .prefix = s->prefix};
                });
            so.group.fetch_source = _sources->fetcher();
        }
#endif
        so.report = [this](ak::proto::ReportBody body) {
            const std::lock_guard lock{_out_mu};
            (void)_outbox->put(std::move(body));
        };
        _server = std::make_unique<server_type>(make_raft_config(host, space), std::move(so));

        if (*_opt.raft_members_only && !node.insecure_plaintext) {
            host.mux().server().set_peer_binding(
                [server = _server.get(), static_peers = _static_peers](
                    X509* presented, const kythira::host_node_id& sender) {
                    const auto id = kn::server_from_cert(presented);
                    return id && to_node_id(*id) == sender && server->allowed_peer(*id);
                });
        }
    }

    void start(sn::module_registry& /*registry*/) override {
        if (!_server) {
            return;
        }
        _server->start();
        if (_opt.data) {
            // Peer RPC (probes, copies, suspect relays) is between members.
            kn::PeerServiceOptions ps;
            ps.server.bind_address = _opt.bind;
            ps.server.port = static_cast<std::uint16_t>(_opt.port + _opt.peer_port_offset);
            ps.server.insecure_plaintext = _plaintext;
            ps.server.tls_cert_path = _tls.cert;
            ps.server.tls_key_path = _tls.key;
            ps.server.client_ca_path = _tls.ca;
            ps.server.max_body_bytes = std::uint64_t{8} << 20U;
            _peer_service = std::make_unique<kn::PeerService>(
                ps, [server = _server.get()](std::uint64_t from, std::vector<std::byte> req,
                                             std::function<void(std::vector<std::byte>)> done) {
                    server->peer_request(from, std::move(req), std::move(done));
                });
            _peer_service->start();
        }
        // Every node listens for hold v2: initiators and gateways reach the
        // leaders of a co-located layout, and gateways reach the members of
        // a split one, on the same port. The gateway role decides what the
        // node serves beyond its own groups (forwarding), not whether it
        // listens.
        kn::HoldListenerOptions lo;
        lo.bind = _opt.bind;
        lo.port = _opt.port;
        lo.plaintext = _plaintext;
        lo.cert_path = _tls.cert;
        lo.key_path = _tls.key;
        lo.ca_path = _tls.ca;
        _sink = std::make_shared<server_sink<server_type>>(*_server);
        _listener = std::make_unique<kn::HoldListener>(lo, _sink);
        _listener->start();
        _scanning = true;
        _scanner = std::thread([this] { scan_loop(); });
        _op_scanner = std::thread([this] { op_scan_loop(); });
    }

    void stop() override {
        _scanning = false;
        if (_scanner.joinable()) {
            _scanner.join();
        }
        if (_op_scanner.joinable()) {
            _op_scanner.join();
        }
        if (_listener) {
            _listener->stop();
            _listener.reset();
        }
        if (_peer_service) {
            _peer_service->stop();
            _peer_service.reset();
        }
        if (_server) {
            _server->stop();
            _server.reset();
        }
        if (_forward_link) {
            _forward_link->stop();  // after the server: its groups hold the link
            _forward_link.reset();
        }
    }

    [[nodiscard]] auto health() const -> sn::module_health override {
        sn::module_health h;
        h.roles = _opt.gateway && _opt.data ? "gateway,data" : (_opt.gateway ? "gateway" : "data");
        if (!_server) {
            h.detail = "not started";
            return h;
        }
        h.healthy = _server->healthy();
        const auto s = _server->stats();
        h.detail = std::to_string(s.groups) + " groups, " + std::to_string(s.leading) + " leading" +
                   (h.healthy ? "" : ", driving loop stalled");
        return h;
    }

    [[nodiscard]] auto metrics() const -> std::vector<sn::module_metric> override {
        if (!_server) {
            return {};
        }
        const auto s = _server->stats();
        std::vector<sn::module_metric> out{
            {"khold_groups", static_cast<double>(s.groups), {}},
            {"khold_groups_leading", static_cast<double>(s.leading), {}},
            {"khold_layouts_accepted_total", static_cast<double>(s.layouts), {}},
            {"khold_groups_founded_total", static_cast<double>(s.founded), {}},
            {"khold_groups_joined_total", static_cast<double>(s.joined), {}},
            {"khold_groups_opened_total", static_cast<double>(s.opened), {}},
            {"khold_groups_retired_total", static_cast<double>(s.retired), {}},
            {"khold_group_create_failures_total", static_cast<double>(s.create_failures), {}},
            {"khold_peer_requests_total", static_cast<double>(s.peer_requests), {}},
            {"khold_peer_copies_served_total", static_cast<double>(s.copies_served), {}},
            {"khold_scrub_found_total", static_cast<double>(s.scrub_found), {}},
            {"khold_store_failures_total", static_cast<double>(s.store_failed), {}},
            {"khold_sessions", static_cast<double>(s.sessions), {}},
            {"khold_forward_groups", static_cast<double>(s.forward_groups), {}},
            {"khold_forwarded_total", static_cast<double>(s.forwarded), {}},
            {"khold_forward_redirects_total", static_cast<double>(s.forward_redirects), {}},
            {"khold_forward_failovers_total", static_cast<double>(s.forward_failovers), {}},
            {"khold_forward_gave_up_total", static_cast<double>(s.forward_gave_up), {}},
        };
        if (_inbox) {
            const std::lock_guard lock{_scan_mu};
            const auto& i = _inbox->stats();
            out.push_back({"khold_layouts_refused_total",
                           static_cast<double>(i.bad_frame + i.bad_signature + i.wrong_server +
                                               i.wrong_volume + i.unreadable),
                           {}});
        }
        if (_op_inbox) {
            const std::lock_guard lock{_op_mu};
            const auto& i = _op_inbox->stats();
            out.push_back({"khold_ops_taken_total", static_cast<double>(i.accepted), {}});
            out.push_back(
                {"khold_ops_refused_total",
                 static_cast<double>(i.bad_frame + i.bad_signature + i.wrong_server + i.unreadable),
                 {}});
        }
        if (_listener) {
            const auto& l = _listener->stats();
            out.push_back({"khold_connections", static_cast<double>(l.open.load()), {}});
            out.push_back({"khold_frames_total", static_cast<double>(l.frames.load()), {}});
            out.push_back({"khold_connections_refused_total",
                           static_cast<double>(l.refused.load() + l.no_identity.load() +
                                               l.handshake_failed.load()),
                           {}});
        }
        return out;
    }

private:
    struct tls_files {
        std::string cert;
        std::string key;
        std::string ca;
    };

    auto make_raft_config(Host& host, const sn::group_space& space) -> raft_config {
        const auto& node = host.config();
        _tls = {node.tls_cert, node.tls_key, node.tls_ca};
        raft_config cfg{
            .node_id = host.node_id(),
            .network_client = typename types::network_client_type{host.client()},
            .network_server = host.server_for(space),
            .store_factory = {},
        };
        cfg.logger = kythira::console_logger{_opt.log_level};
        cfg.logger_factory = [level = _opt.log_level](const std::uint64_t&) {
            return kythira::console_logger{level};
        };
        cfg.config._election_timeout_min = _opt.election_min;
        cfg.config._election_timeout_max = _opt.election_max;
        cfg.config._heartbeat_interval = _opt.heartbeat;
        cfg.config._rpc_timeout = _opt.rpc_timeout;
        cfg.config._read_lease = true;
        cfg.config._commit_rule = kythira::commit_rule::all_in_sync;
        cfg.config._member_deadline = _opt.member_deadline;
        // Pipelined replication: a deep write queue no longer waits a round
        // trip per batch (task 24).
        cfg.config._max_appends_in_flight = _opt.appends_in_flight;
        // A lost InstallSnapshot reply must not stall a rebuild for the 30 s
        // default (task 10c).
        cfg.config._install_snapshot_timeout = std::chrono::milliseconds{5000};
        cfg.config._snapshot_staging_directory = _data_dir / "snapshots";
        return cfg;
    }

    auto scan_loop() -> void {
        auto seen_reloads = tls_reloads.load();
        while (_scanning.load()) {
            std::vector<kn::LayoutInbox::Layout> fresh;
            {
                const std::lock_guard lock{_scan_mu};
                fresh = _inbox->scan();
            }
            for (auto& l : fresh) {
                learn_peers(l.layout);
                _server->accept_layout(std::move(l.layout), std::move(l.frame));
            }
            if (const auto r = tls_reloads.load(); r != seen_reloads) {
                seen_reloads = r;
                reload_tls();
            }
            std::this_thread::sleep_for(_opt.layout_scan);
        }
    }

    auto op_scan_loop() -> void {
        while (_scanning.load()) {
            std::vector<ak::proto::VolumeOp> fresh;
            {
                const std::lock_guard lock{_op_mu};
                fresh = _op_inbox->scan();
            }
            for (auto& op : fresh) {
                _server->accept_volume_op(std::move(op));
            }
            std::this_thread::sleep_for(_opt.op_scan);
        }
    }

    // Raft URLs for every member the layout names, unless KYTHIRA_NODE_PEERS
    // gave one.
    auto learn_peers(const ak::proto::VolumeLayout& l) -> void {
        const std::string scheme = _plaintext ? "http://" : "https://";
        for (const auto& g : l.groups) {
            for (const auto& m : g.members) {
                if (m.server_id == _server_id) {
                    continue;
                }
                const auto id = to_node_id(m.server_id);
                if (_static_peers.contains(std::to_string(m.server_id))) {
                    continue;
                }
                _client->add_peer(
                    id, scheme + kn::endpoint_host(m.endpoint) + ":" + std::to_string(_raft_port));
            }
        }
    }

    static auto to_node_id(std::uint64_t server) -> kythira::host_node_id {
#if defined(KYTHIRA_NODE_ID_TEXT)
        return std::to_string(server);
#else
        return server;
#endif
    }

    auto reload_tls() -> void {
        try {
            if (_listener) {
                _listener->reload_tls();
            }
            if (_peer_service) {
                _peer_service->reload_tls();
            }
            if (_forward_link) {
                _forward_link->reload_tls();
            }
        } catch (const std::exception&) {
            // The old certificate stays; the next SIGHUP tries again.
        }
    }

    khold_options _opt;
    kn::KeyRing _keys;
    std::filesystem::path _data_dir;
    std::uint64_t _server_id{0};
    bool _plaintext{false};
    std::uint16_t _raft_port{0};
    typename Host::client_type* _client{nullptr};
    std::set<std::string> _static_peers;
    tls_files _tls;

    std::unique_ptr<kn::LayoutInbox> _inbox;
    mutable std::mutex _scan_mu;
    std::unique_ptr<kn::ReportOutbox> _outbox;
    std::unique_ptr<kn::OpInbox> _op_inbox;
    mutable std::mutex _op_mu;
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
    kn::SnapshotStores _stores;
    // After _stores, before _server: the groups' fetches go through it,
    // and it reads through the stores.
    std::unique_ptr<kn::HydrationSources> _sources;
#endif
    std::mutex _out_mu;
    std::unique_ptr<server_type> _server;
    std::unique_ptr<kn::PeerService> _peer_service;
    std::shared_ptr<server_sink<server_type>> _sink;
    std::unique_ptr<kn::HoldListener> _listener;
    std::shared_ptr<kn::ForwardLink> _forward_link;
    std::atomic<bool> _scanning{false};
    std::thread _scanner;
    std::thread _op_scanner;
};

}  // namespace kythira::khold_node
