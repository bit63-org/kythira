// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_catalog_group.hpp
/// @brief A data node's replica of the Redis catalog group
///        (.kiro/specs/redis-general-data-types/ task 23, design
///        Component 15).
///
/// The catalog runs on a `multi_raft` host of its own beside the Redis one,
/// on the node's shared Raft client and listener, with one fixed group id
/// inside the module's range (`catalog_group_id`), because its state
/// machine (`redis_catalog::state_machine`) is not the Redis key-value one.
/// The host is built and started with the node but holds **no group** until
/// one of:
///
/// - `KYTHIRA.FORMAT UPGRADE 4` names this node a voter (`create`), which
///   is the only way the group is founded: the upgrade picks the voters
///   once, so every founding replica starts from the same configuration;
/// - a restart finds the voters the founding wrote beside the data
///   directory (`catalog-voters`), for the on-disk stores, whose Raft logs
///   survive the restart;
/// - a peer's message for the group reaches this node, whose host then
///   creates the replica from the descriptor a peer holds
///   (`lookup_descriptor`, the evacuation path's `DESCRIPTOR`): how a
///   restarted in-memory replica, an evacuation's target, or a replica
///   missed by the founding round joins.
///
/// So a cluster that never upgrades to level 4 runs nothing new: no group,
/// no heartbeat, no file. The replica moves with `KYTHIRA.EVACUATE` like
/// any data group (`evacuation_*`).
///
/// The template takes the node's transport types, so `redis_gateway_node`
/// (the Beast or shared listener) and the in-process tests (the message
/// fabric) build the same class; a node holds it as `catalog_group`. A
/// translation unit that instantiates it includes <raft/multi_raft_impl.hpp>
/// itself, as a composition root does (services/README.md, "Boundary
/// rules").

#include <kythira/redis/redis_catalog.hpp>
#include <kythira/redis/redis_data_wire.hpp>

#include <raft/composite_node_id.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/json_serializer.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft.hpp>
#include <raft/persistence.hpp>
#include <raft/replica_evacuation.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace kythira::redis_catalog {

/// What a `catalog_group_impl` needs besides its transport.
struct group_options {
    std::chrono::milliseconds _election_timeout_min{150};
    std::chrono::milliseconds _election_timeout_max{300};
    std::chrono::milliseconds _heartbeat_interval{50};
    std::chrono::milliseconds _rpc_timeout{100};
    /// How long `propose` waits for its entry to apply.
    std::chrono::milliseconds _propose_timeout{2000};
    kythira::log_level _log_level = kythira::log_level::info;
    /// The on-disk stores' data directory: the Raft log goes to
    /// `raft/<group>` and the voters to `catalog-voters`. Empty keeps both
    /// in memory.
    std::filesystem::path _data_dir;
};

/// The transport, store and node id types a catalog host is built from.
template<typename NodeId, typename Client, typename Server, typename Persistence>
struct group_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = NodeId;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using network_client_type = Client;
    using network_server_type = Server;

    using persistence_engine_type = Persistence;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = state_machine<std::uint64_t>;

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

/// `catalog_group` on a host built from `Types` (a `group_types`).
template<typename Types> class catalog_group_impl final : public catalog_group {
public:
    using node_id_type = typename Types::node_id_type;
    using host_type = kythira::multi_raft<Types, std::string, std::uint64_t>;
    using config_type = kythira::multi_raft_config<Types, std::string, std::uint64_t>;
    using descriptor_type = typename host_type::descriptor_type;
    using sm_type = typename Types::state_machine_type;
    using store_factory = std::function<typename Types::persistence_engine_type(std::uint64_t)>;
    /// The descriptor a peer holds (lazy replica creation).
    using lookup = std::function<std::optional<descriptor_type>(std::uint64_t)>;

    /// @param store Opens the group's Raft store.
    catalog_group_impl(node_id_type self, std::uint64_t id,
                       typename Types::network_client_type client,
                       typename Types::network_server_type server, store_factory store, lookup find,
                       group_options opt)
        : _id(id), _opt(std::move(opt)), _logger{_opt._log_level} {
        config_type cfg{
            .node_id = self,
            .network_client = std::move(client),
            .network_server = std::move(server),
            .store_factory = [store =
                                  std::move(store)](const std::uint64_t& g) { return store(g); },
        };
        cfg.logger = kythira::console_logger{_opt._log_level};
        cfg.logger_factory = [level = _opt._log_level](const std::uint64_t&) {
            return kythira::console_logger{level};
        };
        cfg.config._election_timeout_min = _opt._election_timeout_min;
        cfg.config._election_timeout_max = _opt._election_timeout_max;
        cfg.config._heartbeat_interval = _opt._heartbeat_interval;
        cfg.config._rpc_timeout = _opt._rpc_timeout;
        cfg.hibernation = kythira::hibernation_mode::off;
        cfg.executor_stripes = 1;
        // No keys: the split and merge policy has nothing to do here.
        cfg.policy_interval = std::chrono::hours{24};
        if (find) {
            cfg.lookup_descriptor = [find = std::move(find),
                                     id](const std::uint64_t& g) -> std::optional<descriptor_type> {
                if (g != id) {
                    return std::nullopt;
                }
                return find(g);
            };
        }
        _host = std::make_unique<host_type>(std::move(cfg));
        _evacuator = std::make_unique<kythira::replica_evacuator<host_type>>(*_host);
        // A founding replica of an on-disk store comes back with its log.
        if (!_opt._data_dir.empty()) {
            if (auto voters = read_voters()) {
                found(*voters);
            }
        }
    }

    ~catalog_group_impl() override { catalog_group_impl::stop(); }
    catalog_group_impl(const catalog_group_impl&) = delete;
    auto operator=(const catalog_group_impl&) -> catalog_group_impl& = delete;
    catalog_group_impl(catalog_group_impl&&) = delete;
    auto operator=(catalog_group_impl&&) -> catalog_group_impl& = delete;

    void start() override {
        const std::scoped_lock lock(_mu);
        if (!_started) {
            _host->start();
            _started = true;
        }
    }
    void stop() override {
        const std::scoped_lock lock(_mu);
        if (_started) {
            _host->stop();
            _started = false;
        }
    }
    void tick() override {
        if (_started) {
            (void)_host->tick();
        }
    }

    [[nodiscard]] auto group_id() const -> std::uint64_t override { return _id; }

    auto create(const std::vector<std::string>& voters) -> bool override {
        std::vector<node_id_type> ids;
        for (const auto& v : voters) {
            auto id = node_id_traits<node_id_type>::from_text(v);
            if (!id) {
                throw std::invalid_argument("redis catalog: '" + v + "' is not a node id");
            }
            ids.push_back(*id);
        }
        const std::scoped_lock lock(_mu);
        if (_host->has_group(_id)) {
            return false;
        }
        if (!_opt._data_dir.empty()) {
            write_voters(voters);
        }
        found(ids);
        return true;
    }

    [[nodiscard]] auto held() -> bool override { return _host->group_node(_id) != nullptr; }

    [[nodiscard]] auto leading() -> bool override {
        auto* node = _host->group_node(_id);
        return node != nullptr && node->is_leader();
    }

    [[nodiscard]] auto leader() -> std::optional<std::string> override {
        auto* node = _host->group_node(_id);
        if (node == nullptr) {
            return std::nullopt;
        }
        if (node->is_leader()) {
            return text(_host->node_id());
        }
        if (auto l = node->known_leader()) {
            return text(*l);
        }
        return std::nullopt;
    }

    [[nodiscard]] auto voters() -> std::vector<std::string> override {
        std::vector<std::string> out;
        if (auto* node = _host->group_node(_id)) {
            for (const auto& v : node->current_membership().voters) {
                out.push_back(text(v));
            }
        }
        return out;
    }

    auto propose(const batch& b) -> std::optional<apply_result> override {
        try {
            auto* node = _host->group_node(_id);
            if (node == nullptr || !node->is_leader()) {
                return std::nullopt;
            }
            const auto epoch = _host->local_descriptor(_id)->_epoch;
            const auto entry = detail::to_bytes(encode(b));
            auto answer = _host->submit_command(_id, epoch, entry, _opt._propose_timeout).get();
            return decode_apply_result(detail::to_view(answer));
        } catch (const std::exception& e) {
            _logger.log(kythira::log_level::debug, "redis catalog: proposal failed",
                        {{"error", e.what()}});
            return std::nullopt;
        }
    }

    [[nodiscard]] auto read() -> std::optional<state> override {
        auto* node = _host->group_node(_id);
        if (node == nullptr) {
            return std::nullopt;
        }
        return node->with_state_machine([](sm_type& sm) { return sm.snapshot(); });
    }

    [[nodiscard]] auto wait_newer(std::uint64_t since, std::chrono::milliseconds wait)
        -> std::optional<state> override {
        auto* node = _host->group_node(_id);
        if (node == nullptr) {
            return std::nullopt;
        }
        // The state machine's shared part outlives the copy taken here, so
        // the wait does not hold the node's lock.
        auto sm = node->with_state_machine([](sm_type& s) { return s; });
        return sm.wait_newer(since, wait);
    }

    [[nodiscard]] auto descriptor_payload() -> std::optional<std::string> override {
        auto d = kythira::live_descriptor(*_host, _id);
        if (!d) {
            return std::nullopt;
        }
        d->_leader_hint.reset();
        if (leading()) {
            d->_leader_hint = _host->node_id();
        }
        redis_data_wire::routes_payload<std::uint64_t, node_id_type> p;
        p.routes.push_back(std::move(*d));
        return redis_data_wire::encode_routes(p);
    }

    void evacuation_start(const std::string& evacuee, const std::vector<std::string>& targets,
                          std::size_t replicas) override {
        typename kythira::replica_evacuator<host_type>::job j;
        auto e = node_id_traits<node_id_type>::from_text(evacuee);
        if (!e) {
            return;
        }
        j._evacuee = *e;
        for (const auto& t : targets) {
            if (auto id = node_id_traits<node_id_type>::from_text(t)) {
                j._targets.push_back(*id);
            }
        }
        j._replicas = replicas;
        _evacuator->start(std::move(j));
    }

    void evacuation_cancel() override { _evacuator->cancel(); }

    auto evacuation_pass() -> std::optional<evacuation_step> override {
        auto p = _evacuator->pass();
        for (const auto& g : p._led) {
            if (g._group == _id) {
                return evacuation_step{kythira::to_string(g._action),
                                       g._node ? text(*g._node) : std::string{}, g._error};
            }
        }
        return std::nullopt;
    }

private:
    static auto text(const node_id_type& n) -> std::string {
        return node_id_traits<node_id_type>::to_text(n);
    }

    void found(const std::vector<node_id_type>& voters) {
        _host->create_group(descriptor_type{._group_id = _id,
                                            ._range = kythira::unbounded_shard_range<std::string>(),
                                            ._epoch = kythira::shard_epoch{},
                                            ._voters = voters});
        _logger.log(kythira::log_level::info, "redis catalog: replica founded",
                    {{"group", std::to_string(_id)}, {"voters", std::to_string(voters.size())}});
    }

    void write_voters(const std::vector<std::string>& voters) {
        std::filesystem::create_directories(_opt._data_dir);
        const auto path = voters_file(_opt._data_dir);
        const auto tmp = path.string() + ".tmp";
        {
            std::ofstream out(tmp, std::ios::trunc);
            for (const auto& v : voters) {
                out << v << '\n';
            }
            out.flush();
            if (!out) {
                throw std::runtime_error("redis catalog: cannot write " + tmp);
            }
        }
        std::filesystem::rename(tmp, path);
    }

    auto read_voters() -> std::optional<std::vector<node_id_type>> {
        std::ifstream in(voters_file(_opt._data_dir));
        if (!in) {
            return std::nullopt;
        }
        std::vector<node_id_type> out;
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty()) {
                continue;
            }
            auto id = node_id_traits<node_id_type>::from_text(line);
            if (!id) {
                throw std::runtime_error("redis catalog: " + voters_file(_opt._data_dir).string() +
                                         " names '" + line + "', which is not a node id");
            }
            out.push_back(*id);
        }
        if (out.empty()) {
            return std::nullopt;
        }
        return out;
    }

    std::uint64_t _id;
    group_options _opt;
    kythira::console_logger _logger;
    std::mutex _mu;
    std::unique_ptr<host_type> _host;
    std::unique_ptr<kythira::replica_evacuator<host_type>> _evacuator;
    bool _started = false;
};

}  // namespace kythira::redis_catalog
