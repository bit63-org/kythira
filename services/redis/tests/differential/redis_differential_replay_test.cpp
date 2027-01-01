// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_differential_replay_test.cpp
/// @brief The differential suite without containers
///        (.kiro/specs/redis-general-data-types/ task 14's scaffold): the
///        committed Redis 7.2 and Valkey 8 recordings in recs/ replayed
///        against an in-process three-node gateway cluster.
///
/// The cluster is redis_gateway_snapshot_test.cpp's (multi-versioned KV,
/// oracle group, snapshot isolation, mutable values, `--transactions on`, a gateway per host on a
/// real loopback port), with the shards cut at "e" like the container layout
/// (services/redis/docker/differential/kythira.env), so the generator's
/// a..d and e..h keys land on different shards. Each recorded stream is
/// sent to one gateway in RESP2 and again in RESP3 and every reply is
/// classified with the same rules as the container run. This is the check
/// a phase 1 command PR gets in plain CTest; the container run
/// (redis_differential_test.cpp) adds the daemon, real networking and live
/// reference servers.

#define BOOST_TEST_MODULE redis_differential_replay_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_mvcc_state_machine.hpp>
#include <raft/txn_state_machine.hpp>

#include "redis_acl_probes.hpp"
#include "redis_differential.hpp"

#include <boost/json.hpp>

#include <filesystem>
#include <functional>
#include <fstream>
#include <map>
#include <sstream>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)

namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_differential_replay_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

namespace {

using kythira::hibernation_mode;
using kythira::multi_raft;
using kythira::multi_raft_config;
using kythira::redis_acl;
using kythira::redis_gateway;
using kythira::redis_gateway_config;
using kythira::shard_descriptor;
using kythira::shard_epoch;
using kythira::shard_range;
using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::message_fabric;

using key_type = std::string;
using group_id_type = std::uint64_t;
using node_id_t = std::uint64_t;

using kv_type = kythira::redis_kv_mvcc_state_machine<std::uint64_t>;
using txn_sm_type =
    kythira::transactional_state_machine<kv_type, key_type, kythira::redis_kv_partitioner,
                                         kythira::mvcc::on>;

struct host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using network_client_type = fabric_client;
    using network_server_type = fabric_server;

    using persistence_engine_type =
        kythira::memory_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = txn_sm_type;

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

using host_type = multi_raft<host_types, key_type, group_id_type>;
using config_type = multi_raft_config<host_types, key_type, group_id_type>;
using descriptor_type = shard_descriptor<group_id_type, key_type, node_id_t>;
using gateway_type = redis_gateway<host_type, kythira::console_logger, kythira::noop_metrics>;

static_assert(gateway_type::k_snapshot);

constexpr group_id_type k_oracle = 1000;

constexpr std::size_t k_node_count = 3;
constexpr std::uint32_t k_kdf_iters = 1000;

auto range_of(std::optional<key_type> start, std::optional<key_type> end) -> shard_range<key_type> {
    return shard_range<key_type>{._start = std::move(start), ._end = std::move(end)};
}

auto acl_text() -> std::string {
    return "user ops " + redis_acl::hash_secret("ops-secret", k_kdf_iters) + " admin *\n" +
           "user kythira-internal " + redis_acl::hash_secret("internal-secret", k_kdf_iters) +
           " read_write *\n";
}

class cluster {
public:
    cluster() {
        _acl.reload(acl_text());
        const std::vector<node_id_t> voters{1, 2, 3};
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            _hosts.push_back(std::make_unique<host_type>(make_config(id)));
            _hosts.back()->create_group(descriptor_type{._group_id = 1,
                                                        ._range = range_of(std::nullopt, "e"),
                                                        ._epoch = shard_epoch{},
                                                        ._voters = voters});
            _hosts.back()->create_group(descriptor_type{._group_id = 2,
                                                        ._range = range_of("e", std::nullopt),
                                                        ._epoch = shard_epoch{},
                                                        ._voters = voters});
            _hosts.back()->create_oracle_group(voters);
        }
        for (auto& h : _hosts) {
            h->start();
        }
        for (auto& host : _hosts) {
            auto cfg = gateway_config();
            auto resolver = [this](const node_id_t& to) -> std::optional<std::string> {
                if (to < 1 || to > _gateways.size() || !_gateways[to - 1]) {
                    return std::nullopt;
                }
                return "127.0.0.1:" + std::to_string(_gateways[to - 1]->port());
            };
            _gateways.push_back(
                std::make_unique<gateway_type>(*host, _acl, _logger, _metrics, cfg, resolver));
        }
        for (auto& g : _gateways) {
            g->start();
        }
        _running = true;
        for (auto& host : _hosts) {
            _drivers.emplace_back([this, h = host.get()] {
                while (_running.load()) {
                    h->tick();
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
            });
        }
    }

    ~cluster() {
        _running = false;
        for (auto& g : _front_ends) {
            g->stop();
        }
        for (auto& h : _front_end_hosts) {
            h->stop();
        }
        for (auto& t : _drivers) {
            t.join();
        }
        for (auto& g : _gateways) {
            g->stop();
        }
        for (auto& h : _hosts) {
            h->stop();
        }
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    [[nodiscard]] auto host(node_id_t id) -> host_type& { return *_hosts.at(id - 1); }
    [[nodiscard]] auto gateway(node_id_t id) -> gateway_type& { return *_gateways.at(id - 1); }
    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }
    auto reload_acl(const std::string& text) -> void { (void)_acl.reload(text); }

    [[nodiscard]] auto leader_of(group_id_type group) -> node_id_t {
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            auto* n = _hosts[id - 1]->group_node(group);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 0;
    }

    auto await_all_leaders(std::chrono::milliseconds budget) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            if (leader_of(1) != 0 && leader_of(2) != 0 && leader_of(k_oracle) != 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds{200});
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return false;
    }

    /// A node without the data layer (task 16): its host is in no group;
    /// it reaches the shards over KYTHIRA.DATA, their leaders over
    /// KYTHIRA.TXN, and the oracle by asking the data nodes in turn.
    auto add_front_end() -> gateway_type& {
        const auto id = static_cast<node_id_t>(k_node_count + 1 + _front_end_hosts.size());
        _front_end_hosts.push_back(std::make_unique<host_type>(make_config(id)));
        _front_end_hosts.back()->start();
        auto cfg = gateway_config();
        cfg._layer_roles = {kythira::layers::role::gateway, kythira::layers::role::front_end};
        for (node_id_t n = 1; n <= k_node_count; ++n) {
            cfg._data_nodes.push_back("127.0.0.1:" + std::to_string(port(n)));
        }
        _front_ends.push_back(std::make_unique<gateway_type>(
            *_front_end_hosts.back(), _acl, _logger, _metrics, cfg,
            [](const node_id_t&) -> std::optional<std::string> { return std::nullopt; }));
        _front_ends.back()->start();
        return *_front_ends.back();
    }

    /// A gateway without the front end (task 17) over `front_ends`.
    auto add_gateway(const std::vector<std::uint16_t>& front_ends) -> gateway_type& {
        const auto id = static_cast<node_id_t>(k_node_count + 1 + _front_end_hosts.size());
        _front_end_hosts.push_back(std::make_unique<host_type>(make_config(id)));
        _front_end_hosts.back()->start();
        auto cfg = gateway_config();
        cfg._layer_roles = {kythira::layers::role::gateway};
        for (auto p : front_ends) {
            cfg._front_ends.push_back("127.0.0.1:" + std::to_string(p));
        }
        _front_ends.push_back(std::make_unique<gateway_type>(
            *_front_end_hosts.back(), _acl, _logger, _metrics, cfg,
            [](const node_id_t&) -> std::optional<std::string> { return std::nullopt; }));
        _front_ends.back()->start();
        return *_front_ends.back();
    }

private:
    static auto gateway_config() -> redis_gateway_config {
        redis_gateway_config cfg;
        cfg._listen = "127.0.0.1:0";
        cfg._internal_secret = "internal-secret";
        cfg._io_threads = 1;
        cfg._worker_threads = 4;
        cfg._command_timeout = std::chrono::milliseconds{5000};
        cfg._allow_plaintext_forwarding = true;
        // Split layouts here use the secret, not layer identities.
        cfg._insecure_plaintext = true;
        cfg._transactions = true;
        // As services/redis/docker/differential/kythira.env sets them.
        cfg._txn_isolation = kythira::txn_isolation::snapshot;
        cfg._immutable_values = false;
        return cfg;
    }

    auto make_config(node_id_t id) -> config_type {
        config_type cfg{
            .node_id = id,
            .network_client = fabric_client{_fabric, id},
            .network_server = fabric_server{_fabric, id},
            .store_factory =
                [](const group_id_type&) { return host_types::persistence_engine_type{}; },
        };
        cfg.config._election_timeout_min = std::chrono::milliseconds{120};
        cfg.config._election_timeout_max = std::chrono::milliseconds{260};
        cfg.config._heartbeat_interval = std::chrono::milliseconds{25};
        cfg.hibernation = hibernation_mode::off;
        cfg.executor_stripes = 2;
        cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
        cfg.oracle_group = k_oracle;
        return cfg;
    }

    message_fabric _fabric{8};
    redis_acl _acl;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::unique_ptr<host_type>> _front_end_hosts;
    std::vector<std::unique_ptr<gateway_type>> _front_ends;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
};

namespace diff = kythira::redis_diff;

/// A blocking client over the harness's own reply parser.
class resp_client {
public:
    explicit resp_client(std::uint16_t port) : _socket(_io) {
        _socket.connect({boost::asio::ip::make_address("127.0.0.1"), port});
        _socket.set_option(boost::asio::ip::tcp::no_delay(true));
    }

    auto call_raw(const std::vector<std::string>& argv) -> std::string {
        boost::asio::write(_socket, boost::asio::buffer(diff::encode_command(argv)));
        for (;;) {
            std::size_t pos = 0;
            if (diff::parse_reply(_buffer, pos)) {
                auto raw = _buffer.substr(0, pos);
                _buffer.erase(0, pos);
                return raw;
            }
            std::array<char, 65536> chunk{};
            auto n = _socket.read_some(boost::asio::buffer(chunk));
            _buffer.append(chunk.data(), n);
        }
    }

private:
    boost::asio::io_context _io;
    boost::asio::ip::tcp::socket _socket;
    std::string _buffer;
};

auto transient(const diff::reply& r) -> bool {
    return r.kind == diff::reply_kind::error &&
           (r.text.find(", retry") != std::string::npos || r.text.rfind("TRYAGAIN", 0) == 0);
}

auto load_recordings(const std::filesystem::path& dir = KYTHIRA_REDIS_DIFF_RECS_DIR)
    -> std::map<std::uint64_t, std::map<std::string, diff::recording>> {
    std::map<std::uint64_t, std::map<std::string, diff::recording>> out;
    if (!std::filesystem::exists(dir)) {
        return out;
    }
    for (const auto& f : std::filesystem::directory_iterator(dir)) {
        if (f.path().extension() != ".json") {
            continue;
        }
        std::ifstream in(f.path());
        std::stringstream text;
        text << in.rdbuf();
        auto rec = diff::recording_from_json(boost::json::parse(text.str()));
        out[rec.seed][rec.server] = std::move(rec);
    }
    return out;
}

struct replay_result {
    std::vector<diff::difference_row> rows;
    std::size_t compared = 0;
    std::size_t differs = 0;
};

/// Where Redis 7.2 and Valkey 8 themselves disagree, either answer is
/// Redis's (README, "What counts as a match"). An AWS recording comes from
/// one engine, so for those commands the other engine's answer is taken
/// from the committed local recordings of the same seed: the hash-tagged
/// stream is the same stream with other key names, so the entries line up,
/// and key names in the borrowed reply are renamed to the tagged ones.
struct engine_split {
    const diff::recording* redis = nullptr;
    const diff::recording* valkey = nullptr;
    std::map<std::string, std::string> rename;  // local key -> tagged key

    [[nodiscard]] auto alternate(int protocol, std::size_t i, const diff::reply& recorded) const
        -> std::optional<diff::reply> {
        if (redis == nullptr || valkey == nullptr || i >= redis->entries.size()) {
            return std::nullopt;
        }
        const auto& r = protocol == 2 ? redis->entries[i].resp2 : redis->entries[i].resp3;
        const auto& v = protocol == 2 ? valkey->entries[i].resp2 : valkey->entries[i].resp3;
        if (r == v) {
            return std::nullopt;
        }
        auto rr = renamed(diff::parse_one(r));
        auto vr = renamed(diff::parse_one(v));
        if (rr == recorded) {
            return vr;
        }
        if (vr == recorded) {
            return rr;
        }
        return std::nullopt;
    }

    [[nodiscard]] auto renamed(diff::reply r) const -> diff::reply {
        if (const auto it = rename.find(r.text); it != rename.end()) {
            r.text = it->second;
        }
        for (auto& item : r.items) {
            item = renamed(std::move(item));
        }
        return r;
    }
};

/// Replays `first` (and, in lockstep, `second` when it is another server's
/// recording of the same stream) against the gateway `port_for(seed,
/// protocol)` names in each
/// protocol it was recorded in, and classifies every Kythira reply against
/// the recorded ones. A protocol with no recorded replies is skipped (a
/// server that refused `HELLO 3`).
using port_for_fn = std::function<std::uint16_t(std::uint64_t, int)>;

auto replay(const port_for_fn& port_for, const diff::recording& first,
            const diff::recording* second, replay_result& out, const engine_split* split = nullptr,
            const std::vector<diff::rule>& extra_rules = {}) -> void {
    if (second != nullptr) {
        BOOST_REQUIRE_EQUAL(first.entries.size(), second->entries.size());
    }
    for (const int protocol : {2, 3}) {
        auto raw = [&](const diff::recording& r, std::size_t i) -> const std::string& {
            return protocol == 2 ? r.entries[i].resp2 : r.entries[i].resp3;
        };
        if (first.entries.empty() || raw(first, 0).empty()) {
            continue;
        }
        resp_client client(port_for(first.seed, protocol));
        const auto hello = diff::parse_one(
            client.call_raw({"HELLO", std::to_string(protocol), "AUTH", "ops", "ops-secret"}));
        BOOST_REQUIRE(hello.kind != diff::reply_kind::error);
        diff::generator_options opt;
        opt.tag = first.key_tag();
        for (const auto& k : diff::stream_keys(opt)) {
            const std::vector<std::string> del{"DEL", k};
            for (int i = 0; i < 20 && transient(diff::parse_one(client.call_raw(del))); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds{100});
            }
        }
        bool in_multi = false;
        for (std::size_t i = 0; i < first.entries.size(); ++i) {
            const auto& e = first.entries[i];
            const auto rr = diff::parse_one(raw(first, i));
            std::optional<diff::reply> vr;
            if (second != nullptr) {
                vr = diff::parse_one(raw(*second, i));
            } else if (split != nullptr) {
                vr = split->alternate(protocol, i, rr);
            }
            auto kraw = client.call_raw(e.argv);
            for (int attempt = 0; attempt < 20 && !in_multi && transient(diff::parse_one(kraw));
                 ++attempt) {
                std::this_thread::sleep_for(std::chrono::milliseconds{100});
                kraw = client.call_raw(e.argv);
            }
            const auto name = diff::detail::upper(e.argv.front());
            if (name == "MULTI" && rr.kind == diff::reply_kind::simple) {
                in_multi = true;
            } else if (name == "EXEC" || name == "DISCARD") {
                in_multi = false;
            }
            const auto kr = diff::parse_one(kraw);
            ++out.compared;
            const auto v = diff::classify(diff::command{e.argv, e.shape}, rr, vr, kr, extra_rules);
            if (v.result == diff::outcome::same) {
                continue;
            }
            const bool bad = v.result == diff::outcome::differs;
            out.differs += bad ? 1 : 0;
            out.rows.push_back({first.seed, protocol, i, e.argv, rr, vr, kr,
                                bad ? std::string("DIFFERS") : v.rule});
        }
    }
}

}  // namespace

namespace {

/// The typed commands need the format gate raised (Requirement 2), the
/// sorted sets level 8 and the streams 9. This cluster has no catalog group, which
/// UPGRADE needs from level 4 on, so the peers' gate raises each shard
/// through a key it owns ("a" below the "e" cut, "f" above), on its
/// leader, and every replica is awaited.
void raise_format_gate(cluster& c) {
    const auto port = c.port(1);
    resp_client admin(port);
    BOOST_REQUIRE(diff::parse_one(admin.call_raw({"AUTH", "ops", "ops-secret"})).kind !=
                  diff::reply_kind::error);
    diff::reply up;
    for (int i = 0; i < 50; ++i) {
        up = diff::parse_one(admin.call_raw({"KYTHIRA.FORMAT", "UPGRADE", "3"}));
        if (up.kind != diff::reply_kind::error) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{200});
    }
    BOOST_REQUIRE_MESSAGE(up.kind != diff::reply_kind::error, diff::display(up));
    if constexpr (gateway_type::k_node_format_level >= kythira::k_redis_zset_level) {
        const auto level = std::to_string(gateway_type::k_node_format_level);
        for (const auto& [group, key] : {std::pair<group_id_type, std::string>{1, "a"}, {2, "f"}}) {
            resp_client peer(c.port(c.leader_of(group)));
            BOOST_REQUIRE_EQUAL(peer.call_raw({"AUTH", "kythira-internal", "internal-secret"}),
                                "+OK\r\n");
            BOOST_REQUIRE_EQUAL(peer.call_raw({"KYTHIRA.FORMAT", "GATE", level, key}), "+OK\r\n");
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        for (node_id_t n = 1; n <= k_node_count; ++n) {
            resp_client r(c.port(n));
            BOOST_REQUIRE_EQUAL(r.call_raw({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
            for (const std::string key : {"a:gate", "f:gate"}) {
                while (r.call_raw({"ZCARD", key}) != ":0\r\n" &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds{20});
                }
            }
        }
    }
}

/// Every recorded stream, in RESP2 and RESP3, against the gateway on the
/// port `port_for(seed, protocol)` names; every reply classified.
void replay_all(const port_for_fn& port_for) {
    const auto recordings = load_recordings();
    BOOST_REQUIRE(!recordings.empty());

    replay_result result;
    for (const auto& [seed, servers] : recordings) {
        replay(port_for, servers.at("redis"), &servers.at("valkey"), result);
    }
    const auto table = diff::render_difference_table(result.rows);
    BOOST_TEST_MESSAGE(result.compared << " replies compared, " << result.differs << " differ\n"
                                       << table);
    BOOST_TEST(result.differs == 0U, "Kythira differs from both references " << result.differs
                                                                             << " times:\n"
                                                                             << table);
}

// Requirement 25.1: what ElastiCache (Valkey and Redis OSS engines) and
// MemoryDB answered to the generator's hash-tagged streams (recs/aws/,
// recorded by the dispatch-only real-cloud bundle), replayed against the
// co-located cluster, each recording compared with the difference table and
// aws_rules() (what AWS itself does unlike Redis) as the only exceptions
// (and, where Redis and Valkey disagree, the other engine's answer:
// engine_split). Until the first recording run there is
// nothing to replay, and the case says so.
BOOST_AUTO_TEST_CASE(aws_recordings_replay_against_the_gateway, *boost::unit_test::timeout(900)) {
    const auto dir = std::filesystem::path(KYTHIRA_REDIS_DIFF_RECS_DIR) / "aws";
    std::vector<diff::recording> recordings;
    if (std::filesystem::exists(dir)) {
        for (const auto& f : std::filesystem::directory_iterator(dir)) {
            if (f.path().extension() == ".json") {
                std::ifstream in(f.path());
                std::stringstream text;
                text << in.rdbuf();
                recordings.push_back(diff::recording_from_json(boost::json::parse(text.str())));
            }
        }
    }
    if (recordings.empty()) {
        BOOST_TEST_MESSAGE("no AWS recordings in " << dir.string() << " yet");
        return;
    }

    // The engine split needs Redis 7.2's and Valkey 8's answers to the same
    // stream: the local recordings when the AWS run used this generator,
    // else the ones it was compared with, kept in recs/aws/reference/.
    const auto local = load_recordings();
    const auto reference = load_recordings(dir / "reference");
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    raise_format_gate(c);
    std::string report;
    std::size_t differs = 0;
    for (const auto& rec : recordings) {
        engine_split split;
        const auto& refs =
            !local.empty() &&
                    local.begin()->second.begin()->second.generator_version == rec.generator_version
                ? local
                : reference;
        if (const auto it = refs.find(rec.seed);
            it != refs.end() && it->second.contains("redis") && it->second.contains("valkey") &&
            it->second.at("redis").length == rec.length &&
            it->second.at("redis").generator_version == rec.generator_version) {
            split.redis = &it->second.at("redis");
            split.valkey = &it->second.at("valkey");
            diff::generator_options from;
            diff::generator_options to;
            from.tag = split.redis->key_tag();
            to.tag = rec.key_tag();
            from.version = split.redis->generator_version;
            to.version = rec.generator_version;
            const auto a = diff::stream_keys(from);
            const auto b = diff::stream_keys(to);
            for (std::size_t k = 0; k < a.size(); ++k) {
                split.rename[a[k]] = b[k];
            }
        }
        replay_result result;
        replay(
            [&c](std::uint64_t seed, int protocol) {
                return c.port(static_cast<node_id_t>(1 + ((seed + protocol) % k_node_count)));
            },
            rec, nullptr, result, &split, diff::aws_rules());
        differs += result.differs;
        report += "## " + rec.server + " " + rec.version + " (" + rec.date + "), seed " +
                  std::to_string(rec.seed) + ": " + std::to_string(result.compared) +
                  " compared, " + std::to_string(result.differs) + " differ\n\n" +
                  diff::render_difference_table(result.rows) + "\n";
    }
    BOOST_TEST_MESSAGE(report);
    BOOST_TEST(differs == 0U, "Kythira differs from AWS " << differs << " times:\n" << report);
}

// Requirement 25.3: each ElastiCache access string in redis_acl_probes.hpp,
// written after the `none` role, grants on the gateway what Redis 7.2 or
// Valkey 8 grants (recs/acl/access-strings.json, recorded with ACL DRYRUN by
// the container run). Every probe is sent for real as the user, so the
// gateway's own key extraction and per-key access are what is compared.
BOOST_AUTO_TEST_CASE(elasticache_access_strings_grant_what_redis_grants,
                     *boost::unit_test::timeout(600)) {
    std::ifstream in(std::filesystem::path(KYTHIRA_REDIS_DIFF_RECS_DIR) / "acl" /
                     "access-strings.json");
    BOOST_REQUIRE(in.good());
    std::stringstream text;
    text << in.rdbuf();
    const auto rec = diff::acl_recording_from_json(boost::json::parse(text.str()));
    // A stale recording (probes or access strings edited since) fails here:
    // regenerate it with the container run (README).
    BOOST_REQUIRE(rec.probes == diff::acl_probes());
    BOOST_REQUIRE_EQUAL(rec.decisions.size(), diff::access_strings().size());

    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    raise_format_gate(c);
    auto acl = acl_text();
    for (std::size_t i = 0; i < rec.decisions.size(); ++i) {
        BOOST_REQUIRE_EQUAL(rec.decisions[i].first, diff::access_strings()[i]);
        acl += "user as" + std::to_string(i) + " " +
               redis_acl::hash_secret("as-secret", k_kdf_iters) + " none " +
               rec.decisions[i].first + "\n";
    }
    c.reload_acl(acl);

    std::string mismatches;
    std::size_t compared = 0;
    for (std::size_t i = 0; i < rec.decisions.size(); ++i) {
        const auto& [access, by_server] = rec.decisions[i];
        const auto& redis = by_server.at("redis");
        const auto& valkey = by_server.at("valkey");
        BOOST_REQUIRE_EQUAL(redis.size(), rec.probes.size());
        const auto user = "as" + std::to_string(i);
        auto login = [&] {
            auto cl = std::make_unique<resp_client>(c.port(1 + (i % k_node_count)));
            const auto r = diff::parse_one(cl->call_raw({"AUTH", user, "as-secret"}));
            BOOST_REQUIRE_MESSAGE(r.kind != diff::reply_kind::error, access << ": " << r.text);
            return cl;
        };
        auto client = login();
        for (std::size_t j = 0; j < rec.probes.size(); ++j) {
            const auto& probe = rec.probes[j];
            auto kr = diff::parse_one(client->call_raw(probe));
            for (int attempt = 0; attempt < 20 && transient(kr); ++attempt) {
                std::this_thread::sleep_for(std::chrono::milliseconds{100});
                kr = diff::parse_one(client->call_raw(probe));
            }
            const char got = diff::gateway_decision(kr);
            const auto name = diff::detail::upper(probe.front());
            // A fresh connection after QUIT (closed) or RESET (back to the
            // default user), and after a MULTI the user may not DISCARD.
            const bool stuck_in_multi =
                name == "MULTI" && got == 'a' &&
                diff::gateway_decision(diff::parse_one(client->call_raw({"DISCARD"}))) != 'a';
            if (name == "QUIT" || name == "RESET" || stuck_in_multi) {
                client = login();
            }
            if (redis[j] == 'e') {
                continue;
            }
            ++compared;
            if (got != redis[j] && got != valkey[j]) {
                std::string argv;
                for (const auto& a : probe) {
                    argv += (argv.empty() ? "" : " ") + a;
                }
                mismatches += "| `" + access + "` | `" + argv + "` | " + redis[j] + " | " +
                              valkey[j] + " | " + got + " " + diff::display(kr) + " |\n";
            }
        }
    }
    BOOST_TEST_MESSAGE(compared << " access decisions compared");
    BOOST_TEST(mismatches.empty(),
               "the gateway's ACL differs from Redis and Valkey:\n"
               "| access string | probe | Redis | Valkey | Kythira |\n|---|---|---|---|---|\n"
                   << mismatches);
}

}  // namespace

BOOST_AUTO_TEST_CASE(recorded_streams_replay_against_the_gateway, *boost::unit_test::timeout(600)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    raise_format_gate(c);
    replay_all([&c](std::uint64_t seed, int protocol) {
        return c.port(static_cast<node_id_t>(1 + ((seed + protocol) % k_node_count)));
    });
}

// The same streams through a front end that holds no replica
// (.kiro/specs/redis-general-data-types/ task 16, Requirement 18.6): the
// split layout answers with the bytes the co-located one does.
BOOST_AUTO_TEST_CASE(recorded_streams_replay_through_a_front_end_without_data,
                     *boost::unit_test::timeout(600)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    raise_format_gate(c);
    auto& fe = c.add_front_end();
    replay_all([&fe](std::uint64_t, int) { return fe.port(); });
}

// Three layers apart (task 17): gateways over front ends without data over
// data nodes. The gateway holds the connection state and calls a front end
// per command; the bytes are still the co-located ones.
BOOST_AUTO_TEST_CASE(recorded_streams_replay_through_three_layers_apart,
                     *boost::unit_test::timeout(600)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    raise_format_gate(c);
    auto& fe1 = c.add_front_end();
    auto& fe2 = c.add_front_end();
    auto& gw = c.add_gateway({fe1.port(), fe2.port()});
    replay_all([&gw](std::uint64_t, int) { return gw.port(); });
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 0u);
}
