// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// S3 as a service module on a node's Raft host
// (.kiro/specs/s3-compatible-storage/ task 16a;
// .kiro/specs/service-colocation/): a metadata node whose index group runs
// on Raft with the other metadata nodes. s3_gateway_node runs it alone on
// its own Raft listener when KYTHIRA_S3_RAFT_PEERS is set (run_raft.cpp),
// and kythira_node runs it beside the other modules on the node's shared
// listener, in S3's group space (s3_module_registrar.cpp).
//
// `Host` is a service_node::node_host: the module's multi_raft host takes
// the node's client and `server_for(space)`.
//
// Data directory (KYTHIRA_S3_DATA_DIR stand-alone, the node's s3/ in
// kythira_node):
//   index/                  the RocksDB database: the index group's state
//   raft/<group>/           the group's Raft log
//   snapshots/              checkpoints and incoming snapshot transfers
//   changes/                the change log's segments
//   blobs/                  the chunk store
//
// Membership (task 19): the evacuate admin call (s3_migration.hpp) moves
// the index group's replica off a node through learner, promote,
// leadership transfer and remove (raft/replica_evacuation.hpp); every
// member runs the job and acts while it leads. A node joining the group
// starts once with KYTHIRA_S3_RAFT_JOIN=1: it creates no group, and the
// first message from the leader after the evacuation adds it as a learner
// creates its replica (lazy replica creation), which the leader then fills
// with a snapshot.

#include "s3_node.hpp"

#include <kythira/s3/s3_index_state_machine.hpp>
#include <kythira/s3/s3_migration.hpp>
#include <kythira/s3/s3_node_config.hpp>
#include <kythira/s3/s3_raft_metadata.hpp>

#include <raft/binary_file_persistence.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/host_node_id.hpp>
#include <raft/json_serializer.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/replica_evacuation.hpp>
#include <raft/node_core.hpp>
#include <raft/rocksdb_kv_engine.hpp>
#include <raft/service_module.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::s3_node {

using engine_type = kythira::rocksdb_kv_engine;
using index_sm = s3::s3_index_state_machine<engine_type>;

/// S3's multi_raft types on a node whose transport is `Host`'s.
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
    using state_machine_type = index_sm;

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

/// In kythira_node, the node's settings for what S3's own variables leave
/// unset: its id, data directory (s3/), peers (the index group's members,
/// on the node's one Raft listener) and TLS material.
inline auto composite_env(s3::env_lookup env) -> s3::env_lookup {
    return [env = std::move(env)](std::string_view name) -> std::optional<std::string> {
        if (name == "KYTHIRA_S3_DATA_DIR") {
            auto dir = env("KYTHIRA_NODE_DATA_DIR");
            if (!dir) {
                return std::nullopt;
            }
            return (std::filesystem::path(*dir) / "s3").string();
        }
        if (auto v = env(name); v && !v->empty()) {
            return v;
        }
        if (name == "KYTHIRA_S3_NODE_ID") {
            return env("KYTHIRA_NODE_ID");
        }
        if (name == "KYTHIRA_S3_RAFT_PEERS") {
            if (auto peers = env("KYTHIRA_NODE_PEERS")) {
                return peers;
            }
            // A single node: itself, on the node's listener.
            const auto id = env("KYTHIRA_NODE_ID");
            if (!id) {
                return std::nullopt;
            }
            return *id + "=127.0.0.1:" + env("KYTHIRA_NODE_RAFT_PORT").value_or("7400");
        }
        if (name == "KYTHIRA_S3_INTERNAL_TLS_CERT") {
            return env("KYTHIRA_NODE_TLS_CERT");
        }
        if (name == "KYTHIRA_S3_INTERNAL_TLS_KEY") {
            return env("KYTHIRA_NODE_TLS_KEY");
        }
        if (name == "KYTHIRA_S3_INTERNAL_TLS_CA") {
            return env("KYTHIRA_NODE_TLS_CA");
        }
        return std::nullopt;
    };
}

template<typename Host> class s3_module final : public service_node::service_module<Host> {
public:
    using types = module_host_types<Host>;
    using raft_host = kythira::multi_raft<types, std::string, std::uint64_t>;
    using raft_config = kythira::multi_raft_config<types, std::string, std::uint64_t>;
    using metadata = s3::raft_metadata<raft_host>;

    /// @param standalone s3_gateway_node's module: S3's variables only and
    ///        the data directory itself. Otherwise kythira_node's: the
    ///        node's settings fill in what KYTHIRA_S3_* leaves unset.
    explicit s3_module(bool standalone) : _standalone(standalone) {}

    s3_module(const s3_module&) = delete;
    auto operator=(const s3_module&) -> s3_module& = delete;
    s3_module(s3_module&&) = delete;
    auto operator=(s3_module&&) -> s3_module& = delete;
    ~s3_module() override { stop(); }

    [[nodiscard]] auto name() const -> std::string_view override { return "s3"; }
    [[nodiscard]] auto number() const -> std::uint8_t override {
        return service_node::module_numbers::s3;
    }
    [[nodiscard]] auto env_prefix() const -> std::string_view override { return "KYTHIRA_S3_"; }
    [[nodiscard]] auto data_subdir() const -> std::string override {
        return _standalone ? std::string() : std::string("s3");
    }

    [[nodiscard]] auto configure(const service_node::env_lookup& env)
        -> std::optional<std::string> override {
        auto parsed = s3::node_config_from_env(_standalone ? env : composite_env(env));
        if (auto* e = std::get_if<std::string>(&parsed)) {
            return *e;
        }
        _cfg = std::get<s3::node_config>(std::move(parsed));
        if (!_cfg.raft()) {
            return std::string(
                "the S3 module runs the index group on Raft: it needs the "
                "metadata role and KYTHIRA_S3_RAFT_PEERS");
        }
        try {
            _self = parse_id("KYTHIRA_S3_NODE_ID", _cfg.node_id);
            for (const auto& [id, addr] : _cfg.raft_peers) {
                _members.push_back(parse_id("KYTHIRA_S3_RAFT_PEERS", id));
            }
            for (const auto& [id, url] : _cfg.metadata_endpoints) {
                _urls->set(parse_id("KYTHIRA_S3_METADATA_ENDPOINTS", id), url);
            }
        } catch (const std::invalid_argument& e) {
            return std::string(e.what());
        }
        return std::nullopt;
    }

    void register_groups(Host& host, const service_node::group_space& space) override {
        _group = space.first() + 1;
        for (const auto* sub : {"index", "raft", "snapshots", "changes"}) {
            std::filesystem::create_directories(_cfg.data_dir / sub);
        }
        _changes = std::make_unique<kythira::record_segment_store>(
            kythira::record_segment_store_options{._data_dir = _cfg.data_dir / "changes"});
        _host = &host;
        _client = std::make_shared<kythira::mtls::client>(internal_client_config(_cfg));
        auto urls = _urls;
        auto forward = s3::make_group_forwarder<kythira::host_node_id>(
            [client = _client, urls](
                const kythira::host_node_id& to, const std::string& target,
                const std::string& body) -> std::optional<std::pair<unsigned, std::string>> {
                const auto url = urls->find(to);
                if (!url) {
                    return std::nullopt;
                }
                return client->request("POST", *url, target, body, "application/octet-stream",
                                       "kythira-s3");
            },
            [](std::string_view text) -> std::optional<kythira::host_node_id> {
                auto id = kythira::parse_host_peer_node_id(text);
                return id ? std::optional<kythira::host_node_id>(std::move(id).value())
                          : std::nullopt;
            });
        _raft = std::make_unique<raft_host>(make_raft_config(host, space, forward));
        typename metadata::options o;
        o.members = _members;
        o.group = _group;
        o.forward = std::move(forward);
        o.change_log = _changes.get();
        _meta = std::make_unique<metadata>(*_raft, std::move(o));
        if (!joining()) {
            _meta->bootstrap();
        }
        _evacuator = std::make_unique<kythira::replica_evacuator<raft_host>>(*_raft);
        _group_server = std::make_shared<s3::group_server<raft_host>>(
            *_meta, [](const kythira::host_node_id& id) { return kythira::host_node_id_text(id); });
    }

    void start(service_node::module_registry& /*registry*/) override {
        _raft->start();
        _driving = true;
        _driver = std::thread([this] {
            std::uint64_t ticks = 0;
            while (_driving.load(std::memory_order_acquire)) {
                try {
                    (void)_raft->tick();
                    if (++ticks % 50 == 0) {
                        evacuation_pass();
                    }
                } catch (const std::exception& e) {
                    log_line(true, std::string("raft tick failed: ") + e.what());
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        });
        _node = std::make_unique<node>(_cfg);
        _node->set_replicas_source([meta = _meta.get()] {
            std::vector<std::string> out;
            for (const auto& v : meta->membership().first) {
                out.push_back(kythira::host_node_id_text(v));
            }
            return out;
        });
        _node->set_evacuation({
            .start = [this](const s3::evacuation_request& r) { return start_evacuation(r); },
            .status = [this] { return evacuation_status(); },
            .cancel = [this] { return cancel_evacuation(); },
        });
        auto groups = _group_server;
        _node->start_with(
            *_meta, [meta = _meta.get()] { return meta->leads(); },
            [groups](std::string_view method, std::string_view target, std::string_view body) {
                return groups->handle(method, target, body);
            });
        _started = true;
    }

    /// No new request reaches the group once it is being torn down.
    void drain() override {
        if (_node) {
            _node->stop();
        }
    }

    void stop() override {
        drain();
        _driving.store(false, std::memory_order_release);
        if (_driver.joinable()) {
            _driver.join();
        }
        if (_raft) {
            _raft->stop();
        }
        _node.reset();
        _group_server.reset();
        _evacuator.reset();
        _meta.reset();
        _raft.reset();
        _started = false;
    }

    [[nodiscard]] auto health() const -> service_node::module_health override {
        if (!_started) {
            return {false, "not started"};
        }
        if (!_meta->leader()) {
            return {false, "the index group has no leader this node knows of"};
        }
        return {true, {}};
    }

    [[nodiscard]] auto metrics() const -> std::vector<service_node::module_metric> override {
        if (!_meta) {
            return {};
        }
        const auto s = _meta->stats();
        return {{"index_leader", _meta->leads() ? 1.0 : 0.0, {}},
                {"proposals_forwarded", double(s.proposals_forwarded), {}},
                {"proposals_served", double(s.proposals_served), {}},
                {"metadata_unavailable", double(s.unavailable), {}},
                {"raft_term_sum", service_node::raft_term_sum(*_raft), {}}};
    }

private:
    static auto parse_id(std::string_view setting, const std::string& text)
        -> kythira::host_node_id {
        auto id = kythira::parse_host_peer_node_id(text);
        if (!id) {
            throw std::invalid_argument(std::string(setting) + ": " + id.error());
        }
        return std::move(id).value();
    }

    /// Members' internal listener URLs, which an evacuation's targets add
    /// to while the forwarder reads them.
    class url_table {
    public:
        void set(const kythira::host_node_id& id, std::string url) {
            const std::scoped_lock lock(_mutex);
            _urls[id] = std::move(url);
        }
        [[nodiscard]] auto find(const kythira::host_node_id& id) const
            -> std::optional<std::string> {
            const std::scoped_lock lock(_mutex);
            const auto it = _urls.find(id);
            return it == _urls.end() ? std::nullopt : std::optional<std::string>(it->second);
        }
        [[nodiscard]] auto all() const -> std::map<kythira::host_node_id, std::string> {
            const std::scoped_lock lock(_mutex);
            return _urls;
        }

    private:
        mutable std::mutex _mutex;
        std::map<kythira::host_node_id, std::string> _urls;
    };

    /// A first start that joins a running group: no Raft log yet.
    [[nodiscard]] auto joining() const -> bool {
        std::error_code ec;
        return _cfg.raft_join &&
               !std::filesystem::exists(_cfg.data_dir / "raft" / std::to_string(_group), ec);
    }

    /// One evacuation step on the group, if this node leads it. The step
    /// that would remove the evacuee (or hand off its leadership first)
    /// waits until a sweeper pass found every chunk on the replicas that
    /// stay, with the new one among them: under co-located placement a
    /// replica's chunks follow it only through repair, and removing the
    /// evacuee sooner could leave a chunk on it alone.
    void evacuation_pass() {
        const auto job = _evacuator->current();
        if (!job) {
            return;
        }
        const auto [voters, learners] = _meta->membership();
        const bool removes = std::ranges::find(voters, job->_evacuee) != voters.end() &&
                             voters.size() > job->_replicas;
        if (removes && _meta->leads() && _node) {
            std::vector<std::string> ids;
            for (const auto& v : voters) {
                ids.push_back(kythira::host_node_id_text(v));
            }
            if (!_node->chunks_placed_on(std::move(ids))) {
                _waiting_for_chunks.store(true, std::memory_order_release);
                return;
            }
        }
        _waiting_for_chunks.store(false, std::memory_order_release);
        auto pass = _evacuator->pass();
        const std::scoped_lock lock(_evacuation_mutex);
        _last_pass = std::move(pass);
    }

    auto start_evacuation(const s3::evacuation_request& r) -> std::pair<unsigned, std::string> {
        typename kythira::replica_evacuator<raft_host>::job j;
        try {
            j._evacuee = parse_id("node", r.node);
            for (const auto& t : r.targets) {
                const auto id = parse_id("target", t.id);
                if (!t.raft.empty()) {
                    _host->client().add_peer(id, "https://" + t.raft);
                }
                if (!t.internal.empty()) {
                    _urls->set(id, t.internal);
                    _node->learn_member(t.id, t.internal);
                }
                j._targets.push_back(id);
            }
        } catch (const std::invalid_argument& e) {
            return {400, std::string(e.what()) + "\n"};
        }
        const auto [voters, learners] = _meta->membership();
        j._replicas = r.replicas != 0 ? r.replicas : std::max<std::size_t>(voters.size(), 1);
        _evacuator->start(j);
        {
            const std::scoped_lock lock(_evacuation_mutex);
            _last_pass.reset();
        }
        log_line(false, "evacuating node " + r.node + " from the index group");
        boost::json::array passed;
        if (r.fan_out) {
            auto copy = r;
            copy.fan_out = false;
            const auto body = s3::encode_evacuation(copy);
            for (const auto& [id, url] : _urls->all()) {
                if (id == _self) {
                    continue;
                }
                const auto res =
                    _client->request("POST", url, std::string(s3::admin_route_prefix) + "evacuate",
                                     body, "application/json", "kythira-s3");
                if (res && res->first == 200) {
                    passed.push_back(boost::json::string(kythira::host_node_id_text(id)));
                }
            }
        }
        return {200, boost::json::serialize(
                         boost::json::object{{"started", true}, {"passed_to", std::move(passed)}})};
    }

    auto evacuation_status() -> std::pair<unsigned, std::string> {
        boost::json::object o;
        const auto job = _evacuator->current();
        if (job) {
            boost::json::array targets;
            for (const auto& t : job->_targets) {
                targets.push_back(boost::json::string(kythira::host_node_id_text(t)));
            }
            o["job"] = boost::json::object{{"node", kythira::host_node_id_text(job->_evacuee)},
                                           {"targets", std::move(targets)},
                                           {"replicas", job->_replicas}};
        } else {
            o["job"] = nullptr;
        }
        const auto [voters, learners] = _meta->membership();
        const auto ids = [](const auto& list) {
            boost::json::array a;
            for (const auto& v : list) {
                a.push_back(boost::json::string(kythira::host_node_id_text(v)));
            }
            return a;
        };
        o["voters"] = ids(voters);
        o["learners"] = ids(learners);
        o["leads"] = _meta->leads();
        // Done when the evacuee holds no replica any more, as this node's
        // replica sees the group.
        o["done"] = job && std::ranges::find(voters, job->_evacuee) == voters.end() &&
                    std::ranges::find(learners, job->_evacuee) == learners.end();
        const std::scoped_lock lock(_evacuation_mutex);
        if (job && _waiting_for_chunks.load(std::memory_order_acquire)) {
            o["action"] = "wait_for_chunks";
        } else if (_last_pass && !_last_pass->_led.empty()) {
            const auto& g = _last_pass->_led.front();
            o["action"] = kythira::to_string(g._action);
            if (!g._error.empty()) {
                o["error"] = g._error;
            }
        }
        return {200, boost::json::serialize(o)};
    }

    auto cancel_evacuation() -> std::pair<unsigned, std::string> {
        _evacuator->cancel();
        log_line(false, "evacuation cancelled");
        return {200, "{\"cancelled\":true}"};
    }

    auto make_raft_config(Host& host, const service_node::group_space& space,
                          const s3::group_forwarder<kythira::host_node_id>& forward)
        -> raft_config {
        const auto raft_dir = _cfg.data_dir / "raft";
        raft_config cfg{
            .node_id = host.node_id(),
            .network_client = typename types::network_client_type{host.client()},
            .network_server = host.server_for(space),
            .store_factory =
                [raft_dir](const std::uint64_t& group) {
                    return
                        typename types::persistence_engine_type{raft_dir / std::to_string(group)};
                },
        };
        cfg.state_engine = std::make_shared<engine_type>(_cfg.data_dir / "index");
        cfg.state_machine_factory =
            [changes = _changes.get(),
             fetch = s3::make_change_log_fetcher<kythira::host_node_id>(
                 _changes.get(), _members, _self, forward)](const std::uint64_t&) {
                return metadata::template make_state_machine<engine_type>(s3::index_options{},
                                                                          changes, fetch);
            };
        if (joining()) {
            // Not a member yet: a replica appears only once the leader adds
            // this node as a learner and sends it a message. Until it holds
            // the group's log it knows nothing newer than that, so it calls
            // itself a learner and the members the voters, and never
            // campaigns.
            cfg.lookup_descriptor =
                [group = _group, members = _members, self = _self](
                    const std::uint64_t& g) -> std::optional<typename raft_host::descriptor_type> {
                if (g != group) {
                    return std::nullopt;
                }
                typename raft_host::descriptor_type d{};
                d._group_id = group;
                d._range = kythira::shard_range<std::string>{"", std::nullopt};
                d._epoch = kythira::shard_epoch{};
                for (const auto& m : members) {
                    if (m != self) {
                        d._voters.push_back(m);
                    }
                }
                d._learners = {self};
                return d;
            };
        }
        cfg.automatic_split_merge_enabled = false;  // one group
        cfg.hibernation = kythira::hibernation_mode::off;
        cfg.logger = kythira::console_logger{kythira::log_level::warning};
        cfg.logger_factory = [](const std::uint64_t&) {
            return kythira::console_logger{kythira::log_level::warning};
        };
        cfg.config._snapshot_staging_directory = _cfg.data_dir / "snapshots";
        return cfg;
    }

    bool _standalone;
    s3::node_config _cfg;
    kythira::host_node_id _self{};
    std::vector<kythira::host_node_id> _members;
    std::shared_ptr<url_table> _urls = std::make_shared<url_table>();
    std::uint64_t _group = 0;
    Host* _host = nullptr;
    std::shared_ptr<kythira::mtls::client> _client;
    std::unique_ptr<kythira::replica_evacuator<raft_host>> _evacuator;
    std::mutex _evacuation_mutex;
    std::optional<typename kythira::replica_evacuator<raft_host>::pass_type> _last_pass;
    std::atomic<bool> _waiting_for_chunks{false};
    std::unique_ptr<kythira::record_segment_store> _changes;
    std::unique_ptr<raft_host> _raft;
    std::unique_ptr<metadata> _meta;
    std::shared_ptr<s3::group_server<raft_host>> _group_server;
    std::unique_ptr<node> _node;
    std::atomic<bool> _driving{false};
    std::thread _driver;
    std::atomic<bool> _started{false};
};

}  // namespace kythira::s3_node
