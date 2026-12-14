// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// dynamodb_gateway_node on a Raft cluster: a multi_raft host on core's Beast
// transport, a raft_backend over it, and the gateway serving SDK requests and
// peers' forwarded ops (.kiro/specs/dynamodb-compatible-api/ task 7).
//
// Every node creates the same two groups at start (the catalog group and one
// item group, raft_backend::bootstrap_descriptors) with every peer as a
// voter, so a cluster forms as soon as a majority is up. Automatic splitting
// is off until the split policy lands; the groups' state lives in the
// node's engine (memory, or one RocksDB database under the data directory,
// with the Raft logs beside it).
//
// The multi_raft host is a template parameter
// (.kiro/specs/service-colocation/ task 6): the daemon runs
// `standalone_host`, which owns its listener and covers every group id; in
// kythira_node, `cluster_node` runs over the DynamoDB module's host behind
// the node's one Raft listener, and every group id it allocates goes
// through the module's group space so it never collides with another
// module's groups. `run_cluster()` keeps the daemon's shape for the tests.

#include "group_ids.hpp"
#include "group_layout.hpp"
#include "migration_admin.hpp"

#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/gateway.hpp>
#include <kythira/dynamodb/gateway_relay.hpp>
#include <kythira/dynamodb/group_state_machine.hpp>
#include <kythira/dynamodb/migration.hpp>
#include <kythira/dynamodb/forward_op.hpp>
#include <kythira/dynamodb/raft_backend.hpp>
#include <kythira/dynamodb/remote_backend.hpp>
#include <kythira/dynamodb/routed_backend.hpp>
#include <kythira/dynamodb/segment_node.hpp>

#include <raft/beast_http_transport_impl.hpp>
#include <raft/binary_file_persistence.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/host_node_id.hpp>
#include <raft/json_serializer.hpp>
#include <raft/memory_kv_engine.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/node_core.hpp>
#include <raft/node_host.hpp>
#include <raft/persistence.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/remote_segment_store.hpp>
#include <raft/segment_store_move.hpp>
#include <raft/segment_volume_keeper.hpp>
#include <raft/segment_volume_placement.hpp>
#include <raft/service_module.hpp>
#include <raft/split_merge_policy.hpp>

#include <boost/asio.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dynamodb_gateway {

namespace ddb = kythira::dynamodb;
using node_id = kythira::host_node_id;
using serializer = kythira::json_rpc_serializer<std::vector<std::byte>>;
using bundle = kythira::host_transport_types<serializer>;
using client_type = kythira::boost_beast_client<bundle, node_id>;
using server_type = kythira::boost_beast_server<bundle, node_id>;

/// The node's state in memory: nothing survives a restart.
struct memory_storage {
    using engine_type = kythira::memory_kv_engine;
    using persistence_engine_type =
        kythira::memory_persistence_engine<node_id, std::uint64_t, std::uint64_t>;
    static constexpr std::string_view k_name = "memory";
};

/// The cluster's multi_raft types on a node whose transport is `Host`'s.
template<typename Storage, typename Host> struct host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = node_id;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = serializer;

    using network_client_type =
        kythira::transport_client_handle<typename Host::client_type, node_id_type>;
    using network_server_type = typename Host::view_type;

    using persistence_engine_type = typename Storage::persistence_engine_type;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = ddb::dynamo_txn_group_state_machine<typename Storage::engine_type>;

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

/// A peer id from the environment's text.
/// A directory for the life of the process: the memory engine's change
/// log (task 16), which outlives nothing the items do not.
class scratch_dir {
public:
    explicit scratch_dir(const std::string& stem) {
        auto pattern = (std::filesystem::temp_directory_path() / (stem + "-XXXXXX")).string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            throw std::runtime_error("dynamodb_gateway_node: cannot make a scratch directory");
        }
        _path = pattern;
    }
    scratch_dir(const scratch_dir&) = delete;
    auto operator=(const scratch_dir&) -> scratch_dir& = delete;
    scratch_dir(scratch_dir&&) = delete;
    auto operator=(scratch_dir&&) -> scratch_dir& = delete;
    ~scratch_dir() {
        std::error_code ec;
        std::filesystem::remove_all(_path, ec);
    }
    [[nodiscard]] auto path() const -> const std::filesystem::path& { return _path; }

private:
    std::filesystem::path _path;
};

/// The node's change log store: beside the engine, or for the memory
/// engine (or no data directory) in `scratch`, made on first use.
inline auto open_change_log(const ddb::gateway_config& cfg, std::optional<scratch_dir>& scratch,
                            const std::filesystem::path& sub = {})
    -> std::unique_ptr<kythira::record_segment_store> {
    kythira::record_segment_store_options o;
    if (cfg.engine != "memory" && !cfg.data_dir.empty()) {
        o._data_dir = std::filesystem::path(cfg.data_dir) / sub / "change-log";
    } else {
        scratch.emplace("kythira-ddb-change-log");
        o._data_dir = scratch->path();
        // Nothing here outlives the process, so nothing needs to reach
        // the disk.
        o._barriers_enabled = false;
    }
    return std::make_unique<kythira::record_segment_store>(o);
}

inline auto peer_id(const std::string& text) -> node_id {
    auto id = kythira::parse_host_peer_node_id(text);
    if (!id) {
        throw std::invalid_argument("KYTHIRA_DYNAMODB_PEERS: bad node id '" + text +
                                    "': " + id.error());
    }
    return *id;
}

/// A Raft transport: one io_context for a Beast server and client of the
/// given types. The cluster's in the stand-alone daemon (JSON wire); the
/// strong host's, of whatever types the node's own transport has.
template<typename Client, typename Server> struct basic_beast_stack {
    basic_beast_stack(const std::string& bind, std::uint16_t port,
                      const std::unordered_map<node_id, std::string>& urls)
        : _work(boost::asio::make_work_guard(*_ioc)),
          _server(*_ioc, bind, port, kythira::boost_beast_server_config{}, kythira::noop_metrics{}),
          _client(std::in_place, *_ioc, urls, kythira::boost_beast_client_config{},
                  kythira::noop_metrics{}, _ioc) {
        const auto threads = std::max(2U, std::thread::hardware_concurrency() / 2);
        for (unsigned i = 0; i < threads; ++i) {
            _io_threads.emplace_back([this] { _ioc->run(); });
        }
    }

    ~basic_beast_stack() { shutdown(); }
    basic_beast_stack(const basic_beast_stack&) = delete;
    auto operator=(const basic_beast_stack&) -> basic_beast_stack& = delete;
    basic_beast_stack(basic_beast_stack&&) = delete;
    auto operator=(basic_beast_stack&&) -> basic_beast_stack& = delete;

    /// Only after the host has stopped: a running host has RPCs on these
    /// threads.
    auto shutdown() -> void {
        if (_stopped.exchange(true)) {
            return;
        }
        // The client goes first, while the threads still run: its
        // destructor closes its connections and waits for each RPC still
        // in flight to reach its completion handler, which only these
        // threads run. Destroyed after them, a node stopping with an RPC
        // to a silent peer outstanding waited forever.
        _client.reset();
        _server.stop();
        _work.reset();
        _ioc->stop();
        for (auto& t : _io_threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        _io_threads.clear();
    }

    std::shared_ptr<boost::asio::io_context> _ioc{std::make_shared<boost::asio::io_context>()};
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> _work;
    Server _server;
    /// Reset by `shutdown`, before the threads stop.
    std::optional<Client> _client;
    std::vector<std::thread> _io_threads;
    std::atomic<bool> _stopped{false};
};

/// The stand-alone daemon's Raft transport.
using beast_stack = basic_beast_stack<client_type, server_type>;

/// The stand-alone daemon's node: its one module on `beast_stack`.
using standalone_host = kythira::service_node::node_host<client_type, server_type, node_id>;

/// One host's place in the deployment: the cluster's own host, or the
/// strong host (task 27), whose groups span three regions.
struct host_spec {
    /// For log lines: "raft" or "strong raft".
    std::string label;
    node_id self;
    /// Every voter's Raft URL, this node's included.
    std::unordered_map<node_id, std::string> urls;
    std::vector<node_id> voters;
    std::string bind;
    std::uint16_t port = 0;
    /// This voter's place among the sorted founding voters, for its group
    /// id range; none for a joining node, which claims one (task 7 of
    /// .kiro/specs/dynamodb-independent-layers/).
    std::optional<std::size_t> ordinal = 0;
    /// A data node outside the founding voters, or one that left the groups
    /// it founded: it creates no group, and takes replicas only as an
    /// evacuation adds it (lazy replica creation, descriptors from its
    /// peers).
    bool joining = false;
    /// Where this host keeps its snapshots, layout and id reservation
    /// (under the data directory), on a node that keeps its data.
    std::filesystem::path sub;
    /// Raft timings; the host's defaults when unset.
    std::optional<std::chrono::milliseconds> heartbeat;
    std::optional<std::chrono::milliseconds> election_min;
    std::optional<std::chrono::milliseconds> election_max;
    /// The strong host's first layout (`strong_bootstrap_descriptors`)
    /// instead of a cluster's.
    bool strong = false;
};

/// A host's storage: its engine, and its groups' Raft log stores.
template<typename Storage> struct host_storage {
    std::shared_ptr<typename Storage::engine_type> engine;
    std::function<typename Storage::persistence_engine_type(std::uint64_t)> store_factory;
};

/// One multi-raft host: its change log, groups and tick driver, on a
/// node's transport (`Host`, a service_node::node_host) in its group space.
/// Built, started and stopped in the order that leaves no thread or
/// callback behind; neither copied nor moved, since the host's callbacks
/// hold its address.
///
/// Every group id the host uses goes through `space`: the bootstrap groups
/// 1 and 2 (3 on the strong host) and each voter's split range are the
/// daemon's own stand-alone, and sit at `2 << 56` and up in kythira_node
/// (Requirement 4.1). The id reservation file keeps the module's own ids,
/// so its format does not change.
template<typename Storage, typename Host> class host_runtime {
public:
    using types = host_types<Storage, Host>;
    using host_type = kythira::multi_raft<types, std::string, std::uint64_t>;
    using config_type = kythira::multi_raft_config<types, std::string, std::uint64_t>;
    using backend_type = ddb::raft_backend<host_type>;
    using descriptor_type = typename config_type::descriptor_type;
    using traits = kythira::node_id_traits<node_id>;

    /// `change_log`, when given, is the store the groups keep their change
    /// log in (a volume on a segment node, independent layers task 6);
    /// otherwise it is opened here.
    host_runtime(const ddb::gateway_config& cfg, const host_spec& spec,
                 host_storage<Storage> storage,
                 const std::function<void(bool, std::string_view)>& log, Host& node,
                 const kythira::service_node::group_space& space,
                 std::unique_ptr<kythira::segment_store> change_log = nullptr)
        : _keeps_data(cfg.engine != "memory" && !cfg.data_dir.empty()),
          _dir(_keeps_data ? std::filesystem::path(cfg.data_dir) / spec.sub
                           : std::filesystem::path{}),
          // The change log's segments (task 15) live beside the engine; the
          // memory engine's in a scratch directory, gone with the process as
          // its items are. The store outlives the host, whose groups append
          // to it.
          _change_log(change_log ? std::move(change_log)
                                 : std::unique_ptr<kythira::segment_store>(
                                       open_change_log(cfg, _scratch, spec.sub))) {
        config_type hc{
            .node_id = spec.self,
            .network_client = typename types::network_client_type{node.client()},
            .network_server = node.server_for(space),
            .store_factory = [factory = std::move(storage.store_factory)](
                                 const std::uint64_t& group) { return factory(group); },
            .on_group_destroyed = {},
        };
        hc.state_engine = std::move(storage.engine);
        if (spec.heartbeat) {
            hc.config._heartbeat_interval = *spec.heartbeat;
        }
        if (spec.election_min) {
            hc.config._election_timeout_min = *spec.election_min;
        }
        if (spec.election_max) {
            hc.config._election_timeout_max = *spec.election_max;
        }
        // Where a group stages the checkpoints it sends and the snapshots it
        // receives. Without it a leader cannot send a format-1 snapshot, so
        // a follower that fell behind the leader's log (one that was down,
        // or a split child's replica that missed entries) never catches up.
        if (_keeps_data) {
            hc.config._snapshot_staging_directory = _dir / "snapshots";
        } else {
            _snapshot_scratch.emplace("kythira-ddb-snapshots");
            hc.config._snapshot_staging_directory = _snapshot_scratch->path();
        }
        std::filesystem::create_directories(hc.config._snapshot_staging_directory);
        hc.logger = kythira::console_logger{cfg.log_level};
        hc.logger_factory = [level = cfg.log_level](const std::uint64_t&) {
            return kythira::console_logger{level};
        };
        hc.state_machine_factory = [this, ring = cfg.key_ring](const std::uint64_t& group) {
            ddb::dynamo_group_state_machine<typename Storage::engine_type> inner;
            inner.set_sealer(ddb::item_sealer(ring));
            inner.set_change_log(
                _change_log.get(),
                [this, group](const kythira::record_segment_descriptor& d) {
                    fetcher().fetch_change_segment(group, d);
                },
                // A replaced volume's open stream (independent layers
                // task 6), from a peer.
                [this, group](const std::string& stream, std::uint64_t first, std::uint64_t last) {
                    fetcher().fetch_change_tail(group, stream, first, last);
                });
            return typename types::state_machine_type(std::move(inner));
        };
        // Automatic splits (task 24): the host's size policy, on the bytes
        // and keys each group's state machine reports, cut at a partition
        // hash bucket the state machine picks. Never automatic merges: the
        // catalog group reports no size, and a merge policy would read that
        // as small.
        if (cfg.cluster.splits_enabled()) {
            constexpr auto k_never = std::numeric_limits<std::size_t>::max();
            kythira::threshold_split_merge_policy_config pc;
            pc._shard_split_size_bytes = cfg.cluster.split_bytes != 0
                                             ? static_cast<std::size_t>(cfg.cluster.split_bytes)
                                             : k_never;
            pc._shard_split_keys = cfg.cluster.split_keys != 0
                                       ? static_cast<std::size_t>(cfg.cluster.split_keys)
                                       : k_never;
            hc.evaluate_split =
                [policy = kythira::threshold_split_merge_policy<std::uint64_t, std::string,
                                                                typename types::node_id_type>(pc)](
                    const auto& stats) mutable { return policy.evaluate_split(stats); };
        }
        hc.automatic_split_merge_enabled = cfg.cluster.splits_enabled();
        hc.split_merge_interval = cfg.cluster.split_interval;
        // A split's children need fresh group ids: this voter's reserved
        // range (group_ids.hpp), recorded beside a RocksDB node's data, then
        // placed in the module's space.
        _group_ids = std::make_shared<reserved_group_ids>(
            spec.ordinal, cfg.engine == "rocksdb"
                              ? std::optional<std::filesystem::path>(_dir / "group-ids")
                              : std::nullopt);
        // A joining node that claimed a range before a restart has it back.
        if (!spec.ordinal && _keeps_data) {
            std::ifstream in(ddb::migration::id_range_path(_dir));
            std::size_t ordinal = 0;
            if (in >> ordinal) {
                _group_ids->assign(ordinal);
            }
        }
        hc.allocate_group_ids = [ids = _group_ids, space](std::size_t n) {
            auto out = ids->allocate(n);
            for (auto& id : out) {
                id = space.to_host(id);
            }
            return out;
        };
        // A RocksDB node restarts with the groups it last had
        // (group_layout.hpp), saved on every split before the parent applies
        // anything later.
        if (_keeps_data) {
            _layout.emplace(
                _dir / "layout.json", [](const node_id& n) { return traits::to_text(n); },
                [](const std::string& t) { return peer_id(t); });
            hc.on_local_layout_changed = [this, log](const std::vector<descriptor_type>& groups) {
                if (!_layout->save(groups)) {
                    log(true, "cannot save the group layout to " + _layout->path().string() +
                                  "; a restart before the next save may lose a split's groups");
                }
            };
        }
        // A replica an evacuation places here (task 7) is created when its
        // leader first reaches this node: the descriptor, membership
        // included, comes from a peer that holds the group.
        hc.lookup_descriptor =
            [this](const std::uint64_t& group) -> std::optional<descriptor_type> {
            const std::scoped_lock lock(_lookup_mu);
            return _lookup ? _lookup(group) : std::nullopt;
        };
        _host = std::make_unique<host_type>(std::move(hc));
        const auto saved = _layout ? _layout->load() : std::nullopt;
        auto first = spec.strong ? backend_type::strong_bootstrap_descriptors(spec.voters)
                                 : backend_type::bootstrap_descriptors(spec.voters);
        for (auto& d : first) {
            d._group_id = space.to_host(d._group_id);
        }
        // A joining node founds nothing: its replicas come from evacuations.
        // One that held replicas before a restart has them back from its
        // saved layout.
        if (spec.joining) {
            first.clear();
        }
        for (const auto& d : saved ? *saved : first) {
            _host->create_group(d);
        }
    }

    ~host_runtime() { stop(); }
    host_runtime(const host_runtime&) = delete;
    auto operator=(const host_runtime&) -> host_runtime& = delete;
    host_runtime(host_runtime&&) = delete;
    auto operator=(host_runtime&&) -> host_runtime& = delete;

    [[nodiscard]] auto host() -> host_type& { return *_host; }
    [[nodiscard]] auto change_log() -> kythira::segment_store* { return _change_log.get(); }
    /// The split id range this host allocates from (task 7: unassigned on
    /// a joining node until it claims one).
    [[nodiscard]] auto group_ids() -> reserved_group_ids& { return *_group_ids; }
    /// Where this host keeps its files; empty on a node that keeps nothing.
    [[nodiscard]] auto dir() const -> const std::filesystem::path& { return _dir; }

    /// Where a group this node has no replica of is described (task 7);
    /// unset, a message for an unknown group is dropped.
    auto set_lookup(std::function<std::optional<descriptor_type>(std::uint64_t)> f) -> void {
        const std::scoped_lock lock(_lookup_mu);
        _lookup = std::move(f);
    }

    /// The backend a group installing a snapshot fetches the change log
    /// segment it names through; null when there is none.
    auto set_fetch(backend_type* b) -> void { _fetch_via.store(b, std::memory_order_release); }

    /// Starts the groups and the tick driver.
    auto start() -> void {
        _host->start();
        _driving.store(true, std::memory_order_release);
        _driver = std::thread([this] {
            while (_driving.load(std::memory_order_acquire)) {
                _host->tick();
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        });
    }

    /// Stops the driver, then the host. The transport is the node's.
    auto stop() -> void {
        if (_stopped.exchange(true)) {
            return;
        }
        _driving.store(false, std::memory_order_release);
        if (_driver.joinable()) {
            _driver.join();
        }
        if (_host) {
            _host->stop();
            _host.reset();
        }
    }

private:
    /// The backend segment fetches go through; throws before there is one.
    [[nodiscard]] auto fetcher() const -> backend_type& {
        auto* b = _fetch_via.load(std::memory_order_acquire);
        if (b == nullptr) {
            throw kythira::record_segment_error(
                "dynamodb_gateway_node: cannot fetch a change log segment before serving");
        }
        return *b;
    }

    bool _keeps_data;
    std::filesystem::path _dir;
    std::optional<scratch_dir> _scratch;
    std::unique_ptr<kythira::segment_store> _change_log;
    std::atomic<backend_type*> _fetch_via{nullptr};
    std::optional<scratch_dir> _snapshot_scratch;
    std::shared_ptr<reserved_group_ids> _group_ids;
    std::mutex _lookup_mu;
    std::function<std::optional<descriptor_type>(std::uint64_t)> _lookup;
    std::optional<group_layout_file<descriptor_type, node_id>> _layout;
    std::unique_ptr<host_type> _host;
    std::atomic<bool> _driving{false};
    std::thread _driver;
    std::atomic<bool> _stopped{false};
};

/// The strong host's place (task 27): its voters across the three regions,
/// with timings for a wide-area network, under `<data dir>/strong`.
inline auto strong_spec(const ddb::strong_config& k) -> host_spec {
    host_spec spec;
    spec.label = "strong raft";
    spec.self = peer_id(k.node_id);
    for (const auto& [text, p] : k.peers) {
        const auto id = peer_id(text);
        spec.urls.emplace(id, p.url);
        spec.voters.push_back(id);
    }
    spec.bind = k.raft_bind;
    spec.port = k.raft_port;
    spec.ordinal =
        static_cast<std::size_t>(std::distance(k.peers.begin(), k.peers.find(k.node_id)));
    spec.sub = "strong";
    spec.heartbeat = k.heartbeat;
    spec.election_min = k.election_min;
    spec.election_max = k.election_max;
    spec.strong = true;
    return spec;
}

/// The cluster host's place, from `KYTHIRA_DYNAMODB_NODE_ID`, `_PEERS` and
/// `_VOTERS`. A node outside the founding voters has no ordinal: it claims
/// a split id range once it serves (task 7).
inline auto cluster_spec(const ddb::cluster_config& c) -> host_spec {
    auto self = kythira::parse_host_node_id(c.node_id);
    if (!self) {
        throw std::invalid_argument("KYTHIRA_DYNAMODB_NODE_ID: " + self.error());
    }
    host_spec spec;
    spec.label = "raft";
    spec.self = *self;
    for (const auto& [text, url] : c.peers) {
        const auto id = text == c.node_id ? *self : peer_id(text);
        spec.urls.emplace(id, url);
    }
    const auto voters = c.founding_voters();
    for (const auto& text : voters) {
        spec.voters.push_back(text == c.node_id ? *self : peer_id(text));
    }
    spec.bind = c.raft_bind;
    spec.port = c.raft_port;
    const auto at = std::find(voters.begin(), voters.end(), c.node_id);
    spec.ordinal = at == voters.end() ? std::nullopt
                                      : std::optional<std::size_t>(static_cast<std::size_t>(
                                            std::distance(voters.begin(), at)));
    spec.joining = at == voters.end();
    return spec;
}

/// The same, for a node whose data directory says it left the groups it
/// founded (migration.hpp): it joins, but keeps its founding range.
inline auto cluster_spec(const ddb::gateway_config& cfg) -> host_spec {
    auto spec = cluster_spec(cfg.cluster);
    spec.joining = ddb::migration::joining(cfg);
    return spec;
}

/// The strong host's own transport and node (task 27): its voters span
/// three regions, so it listens on its own port
/// (`KYTHIRA_DYNAMODB_STRONG_RAFT_PORT`) whatever node it runs in. Its
/// transport has the node's types, so both hosts are one `host_runtime`
/// type and one backend type.
template<typename Host> class strong_transport {
public:
    explicit strong_transport(const host_spec& spec)
        : _stack(spec.bind, spec.port, spec.urls),
          _node(node_config_of(spec), spec.self, *_stack._client, _stack._server) {}

    strong_transport(const strong_transport&) = delete;
    auto operator=(const strong_transport&) -> strong_transport& = delete;
    strong_transport(strong_transport&&) = delete;
    auto operator=(strong_transport&&) -> strong_transport& = delete;
    ~strong_transport() = default;

    [[nodiscard]] auto node() -> Host& { return _node; }
    /// After the strong host has stopped.
    auto shutdown() -> void { _stack.shutdown(); }

private:
    static auto node_config_of(const host_spec& spec) -> kythira::service_node::node_config {
        kythira::service_node::node_config c;
        c.node_id = kythira::node_id_traits<node_id>::to_text(spec.self);
        c.raft_bind = spec.bind;
        c.raft_port = spec.port;
        return c;
    }

    basic_beast_stack<typename Host::client_type, typename Host::server_type> _stack;
    Host _node;
};

/// A cluster node's DynamoDB: the cluster's host on the node's transport,
/// the strong host on its own (task 27), their backends and the gateway
/// serving from both. Built (groups created, nothing running), then
/// started, then stopped in the order that leaves no thread or callback
/// behind.
template<typename Storage, typename Host> class cluster_node {
public:
    using runtime = host_runtime<Storage, Host>;
    using backend_type = typename runtime::backend_type;
    using routed_type = ddb::routed_backend<backend_type>;
    using gateway_type = ddb::gateway<routed_type>;
    using traits = kythira::node_id_traits<node_id>;

    /// `strong` is the strong host's storage, when the node has one; a
    /// memory node gets a fresh memory engine when none is given.
    cluster_node(ddb::gateway_config cfg, std::function<void(bool, std::string_view)> log,
                 Host& node, const kythira::service_node::group_space& space,
                 host_storage<Storage> local,
                 std::optional<host_storage<Storage>> strong = std::nullopt)
        : _cfg(std::move(cfg)),
          _log(std::move(log)),
          _spec(cluster_spec(_cfg)),
          _node(node),
          _forward(forward_config(_cfg, _cfg.cluster.forward_secret, {}),
                   gateways_of(_cfg.cluster.peer_gateways)),
          _volume_client(volume_client_config(_cfg), {}),
          _local(std::make_unique<runtime>(_cfg, _spec, std::move(local), _log, node, space,
                                           open_change_store())) {
        // Live migration (task 7 of .kiro/specs/dynamodb-independent-layers/):
        // nodes earlier evacuations named, a joining node's lazy replica
        // creation, and its ops sent to a peer while it holds no replica.
        load_learned_peers();
        _local->set_lookup([this](std::uint64_t group) {
            return lookup_descriptor_from_peers<typename runtime::descriptor_type>(
                _forward, peer_gateways(), group);
        });
        // The strong host (task 27), when this node is one of its voters.
        if (_cfg.strong.enabled()) {
            _sspec = strong_spec(_cfg.strong);
            if (!strong) {
                if constexpr (std::is_same_v<Storage, memory_storage>) {
                    strong = host_storage<Storage>{
                        std::make_shared<typename Storage::engine_type>(),
                        [](std::uint64_t) { return typename Storage::persistence_engine_type{}; }};
                } else {
                    throw std::invalid_argument(
                        "dynamodb_gateway_node: no storage for the strong host");
                }
            }
            std::map<std::string, ddb::forward_peer> strong_gateways;
            for (const auto& [text, peer] : _cfg.strong.gateways) {
                strong_gateways.emplace(traits::to_text(peer_id(text)), peer);
            }
            _strong_forward.emplace(forward_config(_cfg, _cfg.strong.forward_secret,
                                                   std::string(ddb::k_strong_forward_path)),
                                    std::move(strong_gateways));
            _strong_transport = std::make_unique<strong_transport<Host>>(*_sspec);
            _strong = std::make_unique<runtime>(
                _cfg, *_sspec, std::move(*strong), _log, _strong_transport->node(),
                kythira::service_node::group_space::standalone(
                    kythira::service_node::module_numbers::dynamodb));
        }

        // Each front end enforces its share of every capacity limit: a
        // client spreading requests over the gateways gets the table's whole
        // limit. One over the voters unless KYTHIRA_DYNAMODB_FRONT_ENDS says
        // how many front ends there are (Requirement 5.2).
        ddb::raft_backend_options options;
        options.capacity_share = _cfg.cluster.front_ends != 0
                                     ? _cfg.cluster.capacity_share()
                                     : 1.0 / static_cast<double>(_spec.voters.size());
        _backend = std::make_unique<backend_type>(
            _local->host(),
            [this](const node_id& to, const std::string& op) {
                return ddb::forward_op(_forward, _forward.peer_of(traits::to_text(to)), op);
            },
            options);
        _backend->set_change_log(_local->change_log());
        _local->set_fetch(_backend.get());
        if (_spec.joining) {
            _backend->set_fallback_peers(
                [this](std::size_t turn) -> std::optional<node_id> { return fallback_peer(turn); });
        }
        // What the routes this node answers a front end without the data
        // role name each voter by: its gateway, where the forward listener
        // is (task 4).
        _backend->set_route_addresses([this](const node_id& n) { return gateway_address(n); });

        // The strong host's backend: its catalog group is the strong
        // catalog, and its ops reach leaders in other regions through their
        // gateways.
        if (_strong) {
            ddb::raft_backend_options so;
            // Leaders may be a region away, and elections take seconds.
            so.attempt_timeout = std::chrono::milliseconds{10000};
            so.deadline = std::chrono::milliseconds{30000};
            so.capacity_share = 1.0 / static_cast<double>(_sspec->voters.size());
            _strong_backend = std::make_unique<backend_type>(
                _strong->host(),
                [this](const node_id& to, const std::string& op) {
                    return _strong_forward->send(traits::to_text(to), op);
                },
                so);
            _strong_backend->set_change_log(_strong->change_log());
            _strong->set_fetch(_strong_backend.get());
        }
        // The gateway serves from both hosts: a key under a strong table id
        // goes to the strong host, everything else to the cluster's.
        _routed = std::make_unique<routed_type>(*_backend, _strong_backend.get());
    }

    ~cluster_node() { stop(); }
    cluster_node(const cluster_node&) = delete;
    auto operator=(const cluster_node&) -> cluster_node& = delete;
    cluster_node(cluster_node&&) = delete;
    auto operator=(cluster_node&&) -> cluster_node& = delete;

    /// Starts the hosts, the gateway and the backends. `kinesis`, when
    /// configured, is where Kinesis streaming destinations publish instead
    /// of the configured endpoint (a co-located Kinesis module); `iam`,
    /// when set, is the IAM the gateway authorizes with (a co-located IAM
    /// module's evaluator).
    auto start(ddb::kinesis_sink kinesis = {}, std::optional<ddb::iam_hooks> iam = {}) -> void {
        _local->start();
        if (_strong) {
            _strong->start();
        }
        if (kinesis.configured()) {
            _cfg.kinesis = std::move(kinesis);
        }
        if (iam) {
            _cfg.iam = std::move(iam);
        }
        _gateway = std::make_unique<gateway_type>(_cfg, *_routed, _log);
        if (_strong_backend) {
            _gateway->set_strong_ops(
                [this](std::string_view op) { return _strong_backend->serve(op); });
        }
        build_migration_admin();
        // A replica whose volume does not answer has stopped applying, and
        // one whose volume moved must restart into it (task 6).
        _gateway->set_health_check([this] { return volume_problem(); });
        _gateway->start();
        _backend->start();
        if (_strong_backend) {
            _strong_backend->start();
        }
        // The segment layer's keeper (task 6): this node's own volume record,
        // and on the catalog leader, volumes moved off lost segment nodes.
        if (!_cfg.cluster.segment_nodes.empty()) {
            _replacer.emplace(
                _cfg.cluster.segment_nodes, _cfg.cluster.volume_replace_after.count(),
                [this](const kythira::segment_node_info& n) {
                    const auto endpoint = ddb::gateway_detail::parse_host_port(n._endpoint);
                    if (!endpoint) {
                        return std::optional<std::pair<std::uint64_t, std::uint64_t>>{};
                    }
                    return kythira::remote_segment_store::probe_space(
                        ddb::make_volume_transport(_volume_client, *endpoint));
                });
            _keeping.store(true, std::memory_order_release);
            _keeper = std::thread([this] { keep_volumes(); });
        }
        // A joining node claims its split id range once a catalog answers.
        if (!_local->group_ids().assigned()) {
            _claiming.store(true, std::memory_order_release);
            _claim = std::thread([this] { claim_id_range(); });
        }
        const auto& c = _cfg.cluster;
        _log(false, "serving " + std::string(_cfg.http.insecure_plaintext ? "http" : "https") +
                        " on " + _cfg.http.bind_address + ":" + std::to_string(_gateway->port()) +
                        ", raft on " + c.raft_bind + ":" + std::to_string(c.raft_port) + ", node " +
                        c.node_id + " of " + std::to_string(_spec.voters.size()) + ", engine " +
                        std::string(Storage::k_name) + ", roles " + _cfg.roles.to_string());
        // The strong host is ready once its catalog has taken this node's
        // seed (ids from `k_strong_table_id_base`; only the first voter's
        // changes anything), which takes a leader that a quorum spanning
        // two regions elected.
        if (_strong_backend) {
            _probing.store(true, std::memory_order_release);
            _probe = std::thread([this] { probe_strong(); });
        }
        _started = true;
    }

    /// Stops taking requests: the probe, the gateway, then the backends.
    auto drain() -> void {
        _probing.store(false, std::memory_order_release);
        if (_probe.joinable()) {
            _probe.join();
        }
        _claiming.store(false, std::memory_order_release);
        if (_claim.joinable()) {
            _claim.join();
        }
        _keeping.store(false, std::memory_order_release);
        if (_keeper.joinable()) {
            _keeper.join();
        }
        // A store move finishes (or is refused) before the store goes.
        if (_move_thread.joinable()) {
            _move_thread.join();
        }
        if (_migration) {
            _migration->stop();
        }
        if (_gateway) {
            // Requests in flight finish first (task 5), up to the drain
            // timeout.
            (void)_gateway->drain();
            _gateway->stop();
        }
        if (_strong_backend) {
            _strong_backend->stop();
        }
        if (_backend) {
            _backend->stop();
        }
    }

    /// Drains, then stops the hosts and the strong host's transport.
    auto stop() -> void {
        if (_stopped.exchange(true)) {
            return;
        }
        drain();
        _started = false;
        // No fetch through a backend once it is gone.
        _local->set_fetch(nullptr);
        if (_strong) {
            _strong->set_fetch(nullptr);
        }
        // The backends go before the hosts do: host_runtime::stop()
        // destroys its multi_raft host, and ~raft_backend() calls
        // set_txn_forwarder() on it. Left to ~cluster_node(), that call
        // locked a mutex inside a freed host, and dynamodb_strong_cluster_test
        // died three ways depending on what the memory held by then: a hang
        // until the fixture's watchdog aborted, "terminate called after
        // throwing std::system_error: Invalid argument", or a segfault. The
        // gateway and the router hold references into the backends, so they
        // go first.
        _gateway.reset();
        _migration.reset();
        _routed.reset();
        _strong_backend.reset();
        _backend.reset();
        if (_strong) {
            _strong->stop();
        }
        if (_strong_transport) {
            _strong_transport->shutdown();
        }
        _local->stop();
    }

    [[nodiscard]] auto started() const -> bool { return _started; }
    /// The API's port once started (tests pass port 0).
    [[nodiscard]] auto port() const -> std::uint16_t { return _gateway ? _gateway->port() : 0; }

    /// `service_node::raft_term_sum` over both hosts' groups held here.
    [[nodiscard]] auto raft_term_sum() const -> double {
        double sum = _local ? kythira::service_node::raft_term_sum(_local->host()) : 0.0;
        if (_strong) {
            sum += kythira::service_node::raft_term_sum(_strong->host());
        }
        return sum;
    }
    [[nodiscard]] auto config() const -> const ddb::gateway_config& { return _cfg; }
    /// The cluster's host, for tests.
    [[nodiscard]] auto raft_host() -> typename runtime::host_type& { return _local->host(); }
    /// The cluster's backend, for tests.
    [[nodiscard]] auto backend() -> backend_type& { return *_backend; }
    /// The volume this node's change log opened (task 6); none with the
    /// `segments` role.
    [[nodiscard]] auto opened_volume() const -> std::optional<kythira::volume_assignment> {
        const std::scoped_lock lock(_volume_mu);
        return _opened;
    }

    /// Why this node is unhealthy for the segment layer (task 6): its
    /// volume does not answer, or the catalog moved it; none otherwise.
    [[nodiscard]] auto volume_problem() const -> std::optional<std::string> {
        const std::scoped_lock lock(_volume_mu);
        if (!_volume_moved.empty()) {
            return _volume_moved;
        }
        if (_remote != nullptr && _opened && !_volume_reachable.load(std::memory_order_acquire)) {
            return "change log volume " + _opened->_volume + " is unreachable on segment node " +
                   _opened->_segment_node;
        }
        return std::nullopt;
    }

private:
    // -- live migration (task 7) ----------------------------------------------

    using target_type = migration_wire::migration_target;

    /// Every other data node's gateway: the settings' and the learned.
    [[nodiscard]] auto peer_gateways() const -> std::vector<ddb::forward_peer> {
        std::map<std::string, ddb::forward_peer> by_id;
        const auto self = traits::to_text(_spec.self);
        for (const auto& [text, peer] : _cfg.cluster.peer_gateways) {
            by_id.insert_or_assign(traits::to_text(peer_id(text)), peer);
        }
        {
            const std::scoped_lock lock(_learned_mu);
            for (const auto& [text, t] : _learned) {
                if (auto peer = ddb::gateway_detail::parse_host_port(t._gateway)) {
                    by_id.insert_or_assign(text, *peer);
                }
            }
        }
        by_id.erase(self);
        std::vector<ddb::forward_peer> out;
        out.reserve(by_id.size());
        for (auto& [text, peer] : by_id) {
            out.push_back(std::move(peer));
        }
        return out;
    }

    /// The `turn`th peer a joining node sends an op to that no node named a
    /// leader for: the founding voters and the learned nodes, in turn.
    [[nodiscard]] auto fallback_peer(std::size_t turn) const -> std::optional<node_id> {
        std::vector<node_id> peers;
        for (const auto& v : _spec.voters) {
            if (v != _spec.self) {
                peers.push_back(v);
            }
        }
        {
            const std::scoped_lock lock(_learned_mu);
            for (const auto& [text, t] : _learned) {
                if (t._id != _spec.self &&
                    std::find(peers.begin(), peers.end(), t._id) == peers.end()) {
                    peers.push_back(t._id);
                }
            }
        }
        if (peers.empty()) {
            return std::nullopt;
        }
        return peers.at(turn % peers.size());
    }

    /// Dials `t` for Raft and addresses its gateway.
    auto apply_target(const target_type& t) -> void {
        if (t._id == _spec.self) {
            return;
        }
        if (!t._raft.empty()) {
            _node.client().add_peer(t._id, t._raft);
        }
        if (auto peer = ddb::gateway_detail::parse_host_port(t._gateway)) {
            _forward.add_peer(traits::to_text(t._id), *peer);
        }
    }

    /// Makes `t` reachable, and remembers it across restarts.
    auto learn_target(const target_type& t) -> void {
        apply_target(t);
        const std::scoped_lock lock(_learned_mu);
        auto& known = _learned[traits::to_text(t._id)];
        known._id = t._id;
        if (!t._raft.empty()) {
            known._raft = t._raft;
        }
        if (!t._gateway.empty()) {
            known._gateway = t._gateway;
        }
        if (_cfg.data_dir.empty()) {
            return;
        }
        boost::json::array out;
        for (const auto& [text, target] : _learned) {
            out.push_back(boost::json::object{
                {"id", text}, {"raft", target._raft}, {"gateway", target._gateway}});
        }
        const auto path = ddb::migration::learned_peers_path(_cfg.data_dir);
        if (!write_durably(path, boost::json::serialize(out) + "\n")) {
            _log(true, "cannot save " + path.string() +
                           "; after a restart this node may not reach the nodes an evacuation "
                           "named");
        }
    }

    auto load_learned_peers() -> void {
        if (_cfg.data_dir.empty()) {
            return;
        }
        const auto path = ddb::migration::learned_peers_path(_cfg.data_dir);
        std::ifstream in(path);
        if (!in) {
            return;
        }
        const std::string text((std::istreambuf_iterator<char>(in)), {});
        std::string why;
        // The saved list is an evacuation's targets; read it as one.
        auto r = migration_wire::parse_evacuation_request(
            "{\"node\":\"0\",\"targets\":" + text + "}", why);
        if (!r) {
            _log(true, "ignoring " + path.string() + ": " + why);
            return;
        }
        for (const auto& t : r->_targets) {
            apply_target(t);
            const std::scoped_lock lock(_learned_mu);
            _learned.insert_or_assign(traits::to_text(t._id), t);
        }
    }

    auto build_migration_admin() -> void {
        typename migration_admin<typename runtime::host_type>::hooks h;
        h._learn_target = [this](const target_type& t) { learn_target(t); };
        h._peer_gateways = [this] { return peer_gateways(); };
        h._release = [this] {
            if (!_cfg.data_dir.empty()) {
                std::filesystem::create_directories(_cfg.data_dir);
                (void)write_durably(ddb::migration::released_marker(_cfg.data_dir),
                                    "released by an evacuation\n");
            }
            _log(false, "migration: released; this node may restart without the data role");
        };
        h._unrelease = [this] {
            std::error_code ec;
            if (!_cfg.data_dir.empty() &&
                std::filesystem::remove(ddb::migration::released_marker(_cfg.data_dir), ec)) {
                _log(false, "migration: an evacuation targets this node; release withdrawn");
            }
        };
        h._store_move = [this](const kythira::https::request& req, bool status) {
            return store_move_route(req, status);
        };
        h._log = [this](const std::string& m) { _log(false, m); };
        _migration = std::make_unique<migration_admin<typename runtime::host_type>>(
            _local->host(), _spec.self, _spec.voters.size(), _forward, std::move(h));
        _gateway->set_admin_handler(
            [this](const kythira::https::request& req, std::string_view op) {
                return _migration->handle(req, op);
            });
    }

    // -- the segment layer (task 6) --------------------------------------------

    static auto volume_client_config(const ddb::gateway_config& cfg) -> ddb::forward_client_config {
        auto f = forward_config(cfg, cfg.cluster.forward_secret, {});
        // A volume call is one segment append or read; a node that takes
        // longer is as good as lost to the apply waiting on it.
        f.timeout = std::chrono::milliseconds{5000};
        return f;
    }

    /// This node's replica id, as volume records name replicas.
    [[nodiscard]] auto self_replica() const -> std::string { return traits::to_text(_spec.self); }

    /// Where this node's change log goes when it has no `segments` role:
    /// the record a moved volume saved, else the first placement, the same
    /// on every node from the settings (a founding voter's distinct from its
    /// peers'; a joining node's on the segment node they use least).
    [[nodiscard]] auto first_assignment() const -> kythira::volume_assignment {
        std::vector<std::string> founders;
        for (const auto& v : _cfg.cluster.founding_voters()) {
            founders.push_back(traits::to_text(peer_id(v)));
        }
        const auto& nodes = _cfg.cluster.segment_nodes;
        auto initial = kythira::initial_volume_assignments(ddb::k_volume_service, founders, nodes);
        const auto self = self_replica();
        if (auto a = kythira::assignment_of(initial, self)) {
            return *a;
        }
        auto node = kythira::choose_segment_node(initial, nodes);
        if (!node) {
            node = kythira::choose_segment_node({}, nodes);
        }
        if (!node) {
            throw std::invalid_argument("KYTHIRA_DYNAMODB_SEGMENT_NODES lists no segment node");
        }
        return {._replica = self,
                ._segment_node = node->_id,
                ._volume = kythira::volume_id_for(ddb::k_volume_service, self),
                ._epoch = 1};
    }

    [[nodiscard]] auto saved_assignment() const -> std::optional<kythira::volume_assignment> {
        if (_cfg.data_dir.empty()) {
            return std::nullopt;
        }
        std::ifstream in(ddb::migration::volume_assignment_path(_cfg.data_dir));
        if (!in) {
            return std::nullopt;
        }
        const std::string text((std::istreambuf_iterator<char>(in)), {});
        auto a = kythira::decode_volume_assignment(text);
        if (a && a->_replica != self_replica()) {
            return std::nullopt;
        }
        return a;
    }

    /// The change log store, always behind a `movable_segment_store` so
    /// an in-place store move (task 7) can swap what is underneath. A saved
    /// record decides where it is: `@local` the node's own directory, a
    /// volume that volume. Without one, the `segments` role keeps it local
    /// (the co-located default) and a node without the role opens its first
    /// placement.
    auto open_change_store() -> std::unique_ptr<kythira::segment_store> {
        auto a = saved_assignment();
        const bool local = a ? a->_segment_node == kythira::k_local_volume
                             : _cfg.roles.has(kythira::layers::role::segments);
        std::unique_ptr<kythira::segment_store> inner;
        if (local) {
            inner = open_change_log(_cfg, _change_scratch);
            const std::scoped_lock lock(_volume_mu);
            _opened = a;
        } else {
            if (!a) {
                a = first_assignment();
            }
            inner = open_volume_store(*a, k_volume_wait);
        }
        auto movable = std::make_unique<kythira::movable_segment_store>(std::move(inner));
        _movable = movable.get();
        return movable;
    }

    /// Opens `a`'s volume, waiting up to `wait` for its segment node (one
    /// that is not up yet). Without `watched` it is the volume this node
    /// watches from the start; a store move passes a flag it raises when
    /// it switches to the volume, so its target is watched from then on.
    auto open_volume_store(const kythira::volume_assignment& a, std::chrono::milliseconds wait,
                           std::shared_ptr<std::atomic<bool>> watched = nullptr)
        -> std::unique_ptr<kythira::remote_segment_store> {
        const bool watch = watched == nullptr;
        if (watch) {
            watched = std::make_shared<std::atomic<bool>>(true);
        }
        const auto node = kythira::segment_node_of(_cfg.cluster.segment_nodes, a._segment_node);
        const auto endpoint =
            node ? ddb::gateway_detail::parse_host_port(node->_endpoint) : std::nullopt;
        if (!endpoint) {
            throw std::invalid_argument("dynamodb_gateway_node: segment node " + a._segment_node +
                                        " is not in KYTHIRA_DYNAMODB_SEGMENT_NODES");
        }
        kythira::segment_volume_transport transport =
            [this, watched, inner = ddb::make_volume_transport(_volume_client, *endpoint)](
                std::vector<std::byte> request) {
                auto r = inner(std::move(request));
                // Only the watched volume speaks for the change log: a
                // move's target before it switches, or the volume a move
                // left, says nothing about the one in use. A silence of the
                // watched one is what makes this node shed its leadership.
                if (watched->load(std::memory_order_acquire)) {
                    _volume_reachable.store(r.has_value(), std::memory_order_release);
                }
                return r;
            };
        const auto deadline = std::chrono::steady_clock::now() + wait;
        std::unique_ptr<kythira::remote_segment_store> remote;
        for (;;) {
            try {
                // A segment node that never held this volume (the first
                // start, or a replacement put it there) creates it at the
                // record's epoch; one that holds it keeps its files.
                kythira::remote_segment_store::assign(transport, a._volume, a._epoch);
                remote =
                    std::make_unique<kythira::remote_segment_store>(transport, a._volume, a._epoch);
                break;
            } catch (const kythira::record_segment_error& e) {
                if (std::chrono::steady_clock::now() >= deadline) {
                    throw kythira::record_segment_error(
                        "dynamodb_gateway_node: segment node " + node->_id + " (" +
                        node->_endpoint + ") did not open volume " + a._volume + ": " + e.what());
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{500});
            }
        }
        if (!watch) {
            return remote;
        }
        {
            const std::scoped_lock lock(_volume_mu);
            _remote = remote.get();
            _opened = a;
            _watched = std::move(watched);
        }
        _log(false, "change log on volume " + a._volume + " epoch " + std::to_string(a._epoch) +
                        " at segment node " + node->_id + " (" + node->_endpoint + ")");
        return remote;
    }

    // -- the in-place store move (task 7) ---------------------------------------

    /// `store-move` starts a move of the change log (`{"to":"local"}` or
    /// `{"to":"volume","segment_node":"<id>"}`) and answers 202;
    /// `store-move/status` answers the last one's report.
    auto store_move_route(const kythira::https::request& req, bool status)
        -> kythira::https::response {
        const auto json = [&req](unsigned code, std::string body) {
            kythira::https::response res{static_cast<boost::beast::http::status>(code),
                                         req.version()};
            res.set(boost::beast::http::field::content_type, "application/json");
            res.body() = std::move(body);
            res.prepare_payload();
            return res;
        };
        const auto refuse = [&json](unsigned code, std::string_view why) {
            return json(code, boost::json::serialize(boost::json::object{{"message", why}}));
        };
        if (status) {
            const std::scoped_lock lock(_move_mu);
            return json(200,
                        _move_status.empty() ? std::string(R"({"state":"none"})") : _move_status);
        }
        std::string why;
        const auto r = migration_wire::parse_store_move_request(req.body(), why);
        if (!r) {
            return refuse(400, why);
        }
        if (_cfg.cluster.segment_nodes.empty()) {
            return refuse(409, "no segment layer: set KYTHIRA_DYNAMODB_SEGMENT_NODES");
        }
        if (_movable == nullptr) {
            return refuse(409, "this node keeps no change log");
        }
        using dest = migration_wire::store_move_request::destination;
        if (r->_to == dest::volume && !r->_segment_node.empty() &&
            !kythira::segment_node_of(_cfg.cluster.segment_nodes, r->_segment_node)) {
            return refuse(400, "segment node " + r->_segment_node +
                                   " is not in KYTHIRA_DYNAMODB_SEGMENT_NODES");
        }
        {
            const std::scoped_lock lock(_volume_mu);
            if (!_volume_moved.empty()) {
                return refuse(409, _volume_moved);
            }
            const bool local = _remote == nullptr;
            if (local && r->_to == dest::local) {
                return refuse(409, "the change log is already local");
            }
            if (!local && r->_to == dest::volume &&
                (r->_segment_node.empty() ||
                 (_opened && r->_segment_node == _opened->_segment_node))) {
                return refuse(409, "the change log is already on that volume");
            }
        }
        if (_moving.exchange(true, std::memory_order_acq_rel)) {
            return refuse(409, "a store move is running");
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
            _moving.store(false, std::memory_order_release);
        });
        return json(202, R"({"started":true})");
    }

    /// The in-place store move (Requirement 11.1, Kinesis's 11.5): copy,
    /// fence, switch, then the record through the catalog. The record is
    /// saved under the fence, so a crash after the switch reopens the new
    /// store, and the keeper publishes a saved record the catalog lacks.
    /// The replica stays a voter throughout; only its apply pauses for the
    /// fence.
    auto run_store_move(const migration_wire::store_move_request& r) -> void {
        using dest = migration_wire::store_move_request::destination;
        const auto self = self_replica();
        boost::json::object status;
        try {
            const auto recorded = kythira::assignment_of(_backend->volume_assignments(), self);
            const auto opened = opened_volume();
            const std::uint64_t expected = recorded ? recorded->_epoch : 0;
            const std::uint64_t epoch = std::max(expected, opened ? opened->_epoch : 0);
            kythira::volume_assignment next{._replica = self, ._epoch = epoch + 1};
            std::unique_ptr<kythira::segment_store> target;
            kythira::remote_segment_store* target_remote = nullptr;
            // Raised at the switch: from then on the target's silences mark
            // the change log unreachable.
            auto target_watched = std::make_shared<std::atomic<bool>>(false);
            if (r._to == dest::local) {
                next._segment_node = std::string(kythira::k_local_volume);
                next._volume = std::string(kythira::k_local_volume);
                target = open_change_log(_cfg, _change_scratch);
            } else {
                next._segment_node =
                    r._segment_node.empty() ? first_assignment()._segment_node : r._segment_node;
                next._volume = kythira::volume_id_for(ddb::k_volume_service, self);
                auto remote = open_volume_store(next, k_volume_wait, target_watched);
                target_remote = remote.get();
                target = std::move(remote);
            }
            kythira::segment_store_move_options options;
            if (r._max_fence_bytes != 0) {
                options._max_fence_bytes = r._max_fence_bytes;
            }
            auto [report, old] = _movable->move_to(
                std::move(target), options, [&](kythira::segment_store&, kythira::segment_store&) {
                    if (!_cfg.data_dir.empty() &&
                        !write_durably(ddb::migration::volume_assignment_path(_cfg.data_dir),
                                       kythira::encode_volume_assignment(next) + "\n")) {
                        throw std::runtime_error("cannot save the new change log record");
                    }
                    // Under the fence: nothing reads `_opened` as stale.
                    const std::scoped_lock lock(_volume_mu);
                    _remote = target_remote;
                    _opened = next;
                    if (_watched) {
                        _watched->store(false, std::memory_order_release);
                    }
                    _watched = target_remote != nullptr ? target_watched : nullptr;
                    if (_watched) {
                        _watched->store(true, std::memory_order_release);
                    }
                    _volume_reachable.store(true, std::memory_order_release);
                });
            const bool published = commit_volume(next, expected);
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
            _log(false, "migration: change log moved to " + next._segment_node + " at epoch " +
                            std::to_string(next._epoch) + ", pause " +
                            std::to_string(report._pause.count()) + " us, fence " +
                            std::to_string(report._fence_bytes) + " bytes");
        } catch (const std::exception& e) {
            status["state"] = "refused";
            status["message"] = e.what();
            _log(true, std::string("migration: change log store move refused: ") + e.what());
        }
        const std::scoped_lock lock(_move_mu);
        _move_status = boost::json::serialize(status);
    }

    /// Records `a` in the catalog in place of the record at `expected`.
    auto commit_volume(const kythira::volume_assignment& a, std::uint64_t expected) -> bool {
        ddb::catalog_command c;
        c.op = ddb::catalog_command::kind::assign_volume;
        c.table.name = a._replica;
        c.table.region = a._segment_node;
        c.table.table_id = a._epoch;
        c.deleted = expected;
        try {
            return _backend->catalog(c).ok();
        } catch (const std::exception&) {
            return false;
        }
    }

    /// The keeper, once a second until drained.
    auto keep_volumes() -> void {
        while (_keeping.load(std::memory_order_acquire)) {
            try {
                keep_volumes_once();
            } catch (const std::exception& e) {
                _log(true, std::string("segment volumes: pass failed: ") + e.what());
            }
            for (int i = 0; i < 10 && _keeping.load(std::memory_order_acquire); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds{100});
            }
        }
    }

    /// One keeper pass. Every node publishes the volume it opened when the
    /// catalog has no newer record of it; the catalog leader moves volumes
    /// off segment nodes that stopped answering; a node whose record moved
    /// saves it and reports itself unhealthy, so a restart opens the new
    /// volume and fetches what it lacks from its peers.
    auto keep_volumes_once() -> void {
        shed_leadership();
        auto current = _backend->volume_assignments();
        const auto opened = opened_volume();
        const auto self = self_replica();
        auto mine = kythira::assignment_of(current, self);
        if (opened && (!mine || mine->_epoch < opened->_epoch)) {
            if (commit_volume(*opened, mine ? mine->_epoch : 0)) {
                _log(false, "published this node's change log volume record at epoch " +
                                std::to_string(opened->_epoch));
            }
            current = _backend->volume_assignments();
        }
        if (_backend->leads_catalog()) {
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now().time_since_epoch())
                                 .count();
            const auto r = _replacer->pass(
                now, current, [this](const kythira::volume_assignment& next, std::uint64_t e) {
                    return commit_volume(next, e);
                });
            if (r._replaced + r._unplaceable + r._failures > 0) {
                _log(r._unplaceable + r._failures > 0,
                     "segment volumes: replaced=" + std::to_string(r._replaced) +
                         " unplaceable=" + std::to_string(r._unplaceable) +
                         " failures=" + std::to_string(r._failures));
                current = _backend->volume_assignments();
            }
        } else {
            _replacer->forget();
        }
        mine = kythira::assignment_of(current, self);
        if (!opened || !mine || mine->_epoch <= opened->_epoch) {
            return;
        }
        const std::scoped_lock lock(_volume_mu);
        // A store move switches `_opened` while this pass runs; the record
        // it published is this node's own, not a move away from it.
        if (!_volume_moved.empty() || (_opened && mine->_epoch <= _opened->_epoch)) {
            return;
        }
        if (!_cfg.data_dir.empty() &&
            !write_durably(ddb::migration::volume_assignment_path(_cfg.data_dir),
                           kythira::encode_volume_assignment(*mine) + "\n")) {
            _log(true, "cannot save the moved volume record; a restart opens the old volume");
        }
        _volume_moved = "change log volume " + mine->_volume + " moved to segment node " +
                        mine->_segment_node + " at epoch " + std::to_string(mine->_epoch) +
                        "; restart this node to open it";
        _log(true, _volume_moved);
    }

    /// A replica whose volume is lost has stopped applying (the store
    /// throws, and the halted group retries the entry), but Raft still lets
    /// it lead, and a leader that cannot apply answers no write it commits.
    /// So each group this node leads hands leadership to another voter
    /// (`scatter`): the followers' logs are complete, only this node's
    /// apply is stuck, so the groups keep serving on their remaining quorum
    /// (Kinesis independent layers Requirement 13.4, which DynamoDB's
    /// Requirement 7.1 takes).
    auto shed_leadership() -> void {
        if (!volume_problem()) {
            _shedding.clear();
            return;
        }
        auto& host = _local->host();
        for (const auto& g : host.group_ids()) {
            auto* n = host.group_node(g);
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
                _shedding.emplace(g, host.scatter(g, std::chrono::milliseconds{5000}));
                _log(true, "change log volume lost; handing leadership of group " +
                               std::to_string(g) + " to another voter");
            } catch (const std::exception& e) {
                _log(true, "cannot hand over group " + std::to_string(g) + ": " + e.what());
            }
        }
    }

    /// Claims this joining node's split id range through the catalog,
    /// retrying until one answers, then keeps it for restarts.
    auto claim_id_range() -> void {
        while (_claiming.load(std::memory_order_acquire)) {
            try {
                ddb::catalog_command claim;
                claim.op = ddb::catalog_command::kind::claim_id_range;
                claim.table.name = traits::to_text(_spec.self);
                claim.table.table_id = _spec.voters.size();
                const auto r = _backend->catalog(claim);
                if (!r.ok() || !r.table) {
                    throw std::runtime_error(r.error_message);
                }
                const auto ordinal = static_cast<std::size_t>(r.table->table_id);
                _local->group_ids().assign(ordinal);
                if (!_local->dir().empty() &&
                    !write_durably(ddb::migration::id_range_path(_local->dir()),
                                   std::to_string(ordinal) + "\n")) {
                    _log(true, "cannot save the claimed split id range; a restart claims it again");
                }
                _log(false, "claimed split id range " + std::to_string(ordinal) +
                                " (group ids from " + std::to_string(_local->group_ids().first()) +
                                ")");
                return;
            } catch (const std::exception&) {
                std::this_thread::sleep_for(std::chrono::milliseconds{500});
            }
        }
    }

    /// Node `n`'s gateway as `host:port`: its `PEER_GATEWAYS` entry, or for
    /// this node, when it lists none for itself, its advertised endpoint or
    /// its listener when that is a reachable address.
    [[nodiscard]] auto gateway_address(const node_id& n) const -> std::optional<std::string> {
        const auto text = traits::to_text(n);
        for (const auto& [id, peer] : _cfg.cluster.peer_gateways) {
            if (traits::to_text(peer_id(id)) == text) {
                return peer.host + ":" + std::to_string(peer.port);
            }
        }
        {
            // A node an evacuation named (task 7).
            const std::scoped_lock lock(_learned_mu);
            if (const auto it = _learned.find(text);
                it != _learned.end() && !it->second._gateway.empty()) {
                return it->second._gateway;
            }
        }
        if (text != traits::to_text(peer_id(_cfg.cluster.node_id))) {
            return std::nullopt;
        }
        if (!_cfg.front.advertised_endpoint.empty()) {
            return _cfg.front.advertised_endpoint;
        }
        const auto& bind = _cfg.http.bind_address;
        if (bind.empty() || bind == "0.0.0.0" || bind == "::" || !_gateway) {
            return std::nullopt;
        }
        return bind + ":" + std::to_string(_gateway->port());
    }

    static auto forward_config(const ddb::gateway_config& cfg, const std::string& secret,
                               std::optional<std::string> path) -> ddb::forward_client_config {
        ddb::forward_client_config f{.secret = secret,
                                     .tls = !cfg.http.insecure_plaintext,
                                     .ca_path = cfg.cluster.forward_ca_path,
                                     .timeout = std::chrono::milliseconds{20000}};
        if (path) {
            f.path = std::move(*path);
        }
        return f;
    }

    /// Keyed by each id's canonical text, which is what the backend asks
    /// for.
    static auto gateways_of(const std::map<std::string, ddb::forward_peer>& peers)
        -> std::map<std::string, ddb::forward_peer> {
        std::map<std::string, ddb::forward_peer> out;
        for (const auto& [text, peer] : peers) {
            out.emplace(traits::to_text(peer_id(text)), peer);
        }
        return out;
    }

    auto probe_strong() -> void {
        while (_probing.load(std::memory_order_acquire)) {
            try {
                ddb::catalog_command seed;
                seed.op = ddb::catalog_command::kind::seed_ids;
                seed.table.table_id = ddb::k_strong_table_id_base;
                if (!_strong_backend->catalog(seed).ok()) {
                    throw std::runtime_error("the strong catalog refused its seed");
                }
                std::string regions;
                for (const auto& r : _cfg.strong.regions()) {
                    regions += (regions.empty() ? "" : ", ") + r;
                }
                _log(false, "strong host ready: strong raft on " + _cfg.strong.raft_bind + ":" +
                                std::to_string(_cfg.strong.raft_port) + ", node " +
                                _cfg.strong.node_id + " of " +
                                std::to_string(_sspec->voters.size()) + " in regions " + regions);
                return;
            } catch (const std::exception&) {
                std::this_thread::sleep_for(std::chrono::milliseconds{200});
            }
        }
    }

    ddb::gateway_config _cfg;
    std::function<void(bool, std::string_view)> _log;
    host_spec _spec;
    Host& _node;
    ddb::forward_client _forward;
    mutable std::mutex _learned_mu;
    /// Nodes evacuations named, by id text.
    std::map<std::string, target_type> _learned;
    /// The segment layer (task 6): the client volume calls and probes go
    /// over, and the volume this node's change log opened, when it has no
    /// `segments` role. Before `_local`, which opens the volume.
    ddb::forward_client _volume_client;
    /// How long opening a volume waits for its segment node: at start, and
    /// for a store move's target. A store move once had ten seconds and
    /// failed under rootless Podman with "volume dynamodb-2 is unreachable"
    /// (main run 48431705151): it was ddb-2's first call to ddb-seg-2, so
    /// the name had never resolved, and the move came right after ddb-fe
    /// was SIGKILLed and restarted. While aardvark-dns forwards a dead name
    /// upstream it answers nothing on the network for 30 s or more
    /// (bounded_resolver.hpp), and the bounded resolver fails a cold name
    /// until its one lookup returns, so every try in the ten seconds failed
    /// without reaching the segment node. The move runs on its own thread
    /// and the caller polls its status, so waiting longer costs nothing.
    static constexpr auto k_volume_wait = std::chrono::seconds{60};
    mutable std::mutex _volume_mu;
    std::optional<kythira::volume_assignment> _opened;
    kythira::remote_segment_store* _remote = nullptr;
    std::string _volume_moved;
    std::atomic<bool> _volume_reachable{true};
    /// Whether the volume in use is watched (under `_volume_mu`); lowered
    /// when a store move leaves it.
    std::shared_ptr<std::atomic<bool>> _watched;
    /// The change log's local directory when the memory engine (or no data
    /// directory) puts it in scratch, and the movable store every group
    /// appends through (task 7). Before `_local`, which opens them.
    std::optional<scratch_dir> _change_scratch;
    kythira::movable_segment_store* _movable = nullptr;
    std::unique_ptr<runtime> _local;
    std::optional<host_spec> _sspec;
    std::optional<ddb::forward_client> _strong_forward;
    std::unique_ptr<strong_transport<Host>> _strong_transport;
    std::unique_ptr<runtime> _strong;
    std::unique_ptr<backend_type> _backend;
    std::unique_ptr<backend_type> _strong_backend;
    std::unique_ptr<routed_type> _routed;
    std::unique_ptr<gateway_type> _gateway;
    std::atomic<bool> _probing{false};
    std::thread _probe;
    std::unique_ptr<migration_admin<typename runtime::host_type>> _migration;
    std::atomic<bool> _claiming{false};
    std::thread _claim;
    std::optional<kythira::volume_replacer> _replacer;
    /// Leadership transfers in flight, by group (keeper thread only).
    std::map<std::uint64_t, typename runtime::host_type::future_type> _shedding;
    std::atomic<bool> _keeping{false};
    std::thread _keeper;
    /// The in-place store move: one at a time, its last report.
    std::atomic<bool> _moving{false};
    std::thread _move_thread;
    std::mutex _move_mu;
    std::string _move_status;
    std::atomic<bool> _started{false};
    std::atomic<bool> _stopped{false};
};

/// A front end without the data role (.kiro/specs/dynamodb-independent-
/// layers/ task 4, `KYTHIRA_DYNAMODB_ROLES=gateway,front_end`): no Raft, no
/// replica and no leader-side workers. Its gateway's handlers run over a
/// `remote_backend` that asks the data nodes in `KYTHIRA_DYNAMODB_DATA_NODES`
/// for routes and sends each op, with its route's epoch, to the gateway of
/// the data node the routes name, over the same authenticated forward
/// channel voters use between themselves.
class front_end_node {
public:
    using remote_type = ddb::remote_backend<node_id, std::uint64_t>;
    using gateway_type = ddb::gateway<remote_type>;

    front_end_node(ddb::gateway_config cfg, std::function<void(bool, std::string_view)> log)
        : _cfg(std::move(cfg)),
          _log(std::move(log)),
          _forward(ddb::forward_client_config{.secret = _cfg.cluster.forward_secret,
                                              .tls = !_cfg.http.insecure_plaintext,
                                              .ca_path = _cfg.cluster.forward_ca_path,
                                              .timeout = std::chrono::milliseconds{20000}},
                   {}) {
        if (_cfg.cluster.data_nodes.empty()) {
            throw std::invalid_argument(
                "a front end without the data role needs KYTHIRA_DYNAMODB_DATA_NODES");
        }
        std::vector<std::string> seeds;
        for (const auto& p : _cfg.cluster.data_nodes) {
            seeds.push_back(p.host + ":" + std::to_string(p.port));
        }
        ddb::raft_backend_options options;
        options.capacity_share = _cfg.cluster.capacity_share();
        _backend = std::make_unique<remote_type>(
            std::move(seeds),
            [this](const std::string& address,
                   const std::string& op) -> std::optional<std::string> {
                return ddb::forward_op(_forward, ddb::gateway_detail::parse_host_port(address), op);
            },
            options);
    }

    ~front_end_node() { stop(); }
    front_end_node(const front_end_node&) = delete;
    auto operator=(const front_end_node&) -> front_end_node& = delete;
    front_end_node(front_end_node&&) = delete;
    auto operator=(front_end_node&&) -> front_end_node& = delete;

    auto start(ddb::kinesis_sink kinesis = {}, std::optional<ddb::iam_hooks> iam = {}) -> void {
        if (kinesis.configured()) {
            _cfg.kinesis = std::move(kinesis);
        }
        if (iam) {
            _cfg.iam = std::move(iam);
        }
        _gateway = std::make_unique<gateway_type>(_cfg, *_backend, _log);
        _gateway->start();
        std::string data;
        for (const auto& p : _cfg.cluster.data_nodes) {
            data += (data.empty() ? "" : ",") + p.host + ":" + std::to_string(p.port);
        }
        _log(false, "serving " + std::string(_cfg.http.insecure_plaintext ? "http" : "https") +
                        " on " + _cfg.http.bind_address + ":" + std::to_string(_gateway->port()) +
                        ", no replica, data nodes " + data + ", one of " +
                        std::to_string(_cfg.cluster.front_ends) + " front ends, roles " +
                        _cfg.roles.to_string());
    }

    auto drain() -> void {
        if (_gateway) {
            (void)_gateway->drain();
            _gateway->stop();
        }
    }

    auto stop() -> void {
        drain();
        _gateway.reset();
    }

    [[nodiscard]] auto port() const -> std::uint16_t { return _gateway ? _gateway->port() : 0; }
    [[nodiscard]] auto gateway() -> gateway_type& { return *_gateway; }
    /// The route cache, for tests and metrics.
    [[nodiscard]] auto backend() -> remote_type& { return *_backend; }

private:
    ddb::gateway_config _cfg;
    std::function<void(bool, std::string_view)> _log;
    ddb::forward_client _forward;
    std::unique_ptr<remote_type> _backend;
    std::unique_ptr<gateway_type> _gateway;
};

/// A gateway alone (`KYTHIRA_DYNAMODB_ROLES=gateway`, task 5 of
/// .kiro/specs/dynamodb-independent-layers/): no Raft and no backend; it
/// verifies each request and hands it to a front end in
/// `KYTHIRA_DYNAMODB_FRONT_END_NODES` (gateway_relay.hpp).
class gateway_relay_node {
public:
    gateway_relay_node(ddb::gateway_config cfg, std::function<void(bool, std::string_view)> log)
        : _cfg(std::move(cfg)), _log(std::move(log)) {}

    ~gateway_relay_node() { stop(); }
    gateway_relay_node(const gateway_relay_node&) = delete;
    auto operator=(const gateway_relay_node&) -> gateway_relay_node& = delete;
    gateway_relay_node(gateway_relay_node&&) = delete;
    auto operator=(gateway_relay_node&&) -> gateway_relay_node& = delete;

    auto start(std::optional<ddb::iam_hooks> iam = {}) -> void {
        if (iam) {
            _cfg.iam = std::move(iam);
        }
        _relay = std::make_unique<ddb::gateway_relay>(_cfg, _log);
        _relay->start();
        std::string front_ends;
        for (const auto& p : _cfg.cluster.front_end_nodes) {
            front_ends += (front_ends.empty() ? "" : ",") + p.host + ":" + std::to_string(p.port);
        }
        _log(false, "serving " + std::string(_cfg.http.insecure_plaintext ? "http" : "https") +
                        " on " + _cfg.http.bind_address + ":" + std::to_string(_relay->port()) +
                        ", gateway only, front ends " + front_ends + ", roles " +
                        _cfg.roles.to_string());
    }

    auto drain() -> void {
        if (_relay) {
            (void)_relay->drain();
            _relay->stop();
        }
    }

    auto stop() -> void {
        drain();
        _relay.reset();
    }

    [[nodiscard]] auto port() const -> std::uint16_t { return _relay ? _relay->port() : 0; }
    [[nodiscard]] auto relay() -> ddb::gateway_relay& { return *_relay; }

private:
    ddb::gateway_config _cfg;
    std::function<void(bool, std::string_view)> _log;
    std::unique_ptr<ddb::gateway_relay> _relay;
};

/// A gateway alone, run until `wait()` returns.
inline auto run_gateway_relay(const ddb::gateway_config& cfg,
                              const std::function<void(bool, std::string_view)>& log,
                              const std::function<void()>& wait) -> void {
    gateway_relay_node serving(cfg, log);
    serving.start();
    wait();
    serving.stop();
}

/// A front end without the data role, run until `wait()` returns.
inline auto run_front_end(const ddb::gateway_config& cfg,
                          const std::function<void(bool, std::string_view)>& log,
                          const std::function<void()>& wait) -> void {
    front_end_node serving(cfg, log);
    serving.start();
    wait();
    serving.stop();
}

/// The stand-alone daemon's cluster node: builds and runs the node until
/// `wait()` returns, then shuts it down in the order that leaves no thread
/// or callback behind. Its Raft listener is `KYTHIRA_DYNAMODB_RAFT_BIND`
/// and `_PORT` with the JSON wire, and its group ids are the daemon's
/// own, as they always were. `strong` is the strong host's storage (task
/// 27), when the node has one; a memory node gets a fresh memory engine
/// when none is given.
template<typename Storage>
auto run_cluster(
    const ddb::gateway_config& cfg, std::shared_ptr<typename Storage::engine_type> engine,
    const std::function<typename Storage::persistence_engine_type(std::uint64_t)>& store_factory,
    const std::function<void(bool, std::string_view)>& log, const std::function<void()>& wait,
    std::optional<host_storage<Storage>> strong = std::nullopt) -> void {
    const auto spec = cluster_spec(cfg.cluster);
    beast_stack stack(spec.bind, spec.port, spec.urls);
    kythira::service_node::node_config nc;
    nc.node_id = cfg.cluster.node_id;
    nc.raft_bind = spec.bind;
    nc.raft_port = spec.port;
    standalone_host node(nc, spec.self, *stack._client, stack._server);
    {
        cluster_node<Storage, standalone_host> serving(
            cfg, log, node,
            kythira::service_node::group_space::standalone(
                kythira::service_node::module_numbers::dynamodb),
            host_storage<Storage>{std::move(engine), store_factory}, std::move(strong));
        serving.start();
        wait();
        serving.stop();
    }
    stack.shutdown();
}

/// The in-process cluster tests all run the memory engine, so that one
/// instantiation is compiled once, in `run_cluster_memory.cpp`
/// (`kythira_dynamodb_run_cluster_memory`), instead of in each of them
/// (.kiro/specs/heavy-translation-unit-split/ task 5). A TU that calls it
/// links that library.
extern template auto run_cluster<memory_storage>(
    const ddb::gateway_config& cfg, std::shared_ptr<memory_storage::engine_type> engine,
    const std::function<memory_storage::persistence_engine_type(std::uint64_t)>& store_factory,
    const std::function<void(bool, std::string_view)>& log, const std::function<void()>& wait,
    std::optional<host_storage<memory_storage>> strong) -> void;

}  // namespace dynamodb_gateway
