// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One khold stripe group under real Raft nodes over the network simulator
// (.kiro/specs/khold-block-service/ task 7): servers 1 and 2 hold data in
// block stores on their own in-memory file layers, server 3 is the
// witness. Every node's engine is an append_sink_persistence whose sink is
// the member's StripeGroup, and its state machine applies to the same
// group; the commit rule is all_in_sync. Log storage and block stores
// survive a node's restart (and, with power_loss, lose what was not
// synced); a restarted data replica records its unapplied entries as
// suspect before its node starts, as khold_node will.

#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/append_sink.hpp>
#include <raft/persistence.hpp>
#include <raft/raft.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>
#include <kythira/khold/group_command.hpp>
#include <kythira/khold/stripe_group.hpp>

#include <algorithm>
#include <cerrno>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace khold_raft_group {

namespace kh = kythira::khold;

using memory_engine_t = kythira::memory_persistence_engine<>;
using log_entry_t = memory_engine_t::log_entry_t;
using snapshot_t = memory_engine_t::snapshot_t;

inline constexpr std::uint64_t seed_index = 10;
// A data replica the controller may bring in to replace a member (task 10
// moves, drive and server loss): its drive is ready from the start, its
// node starts only in add_spare(), knowing itself a learner.
inline constexpr std::uint64_t spare_id = 4;
inline constexpr std::size_t max_members = 4;
inline constexpr std::uint64_t seed_term = 1;
inline constexpr std::uint64_t witness_id = 3;
inline constexpr std::uint64_t group_id = 100;
inline constexpr std::uint32_t block_size = 4096;
inline constexpr std::uint64_t column_blocks = 256;
inline constexpr const char* store_dir = "/drive0/g100";

// The log storage one node keeps across a restart.
struct shared_store {
    std::mutex mu;
    memory_engine_t state;
    // A log device model (design "Failure cases", `log_full`): once set,
    // every write to the log or the hard state fails as a full device's
    // does (ENOSPC), as kythira's binary log engine throws.
    bool full{false};
};

class shared_engine {
public:
    using log_entry_t = khold_raft_group::log_entry_t;
    using snapshot_t = khold_raft_group::snapshot_t;

    explicit shared_engine(std::shared_ptr<shared_store> s) : _s(std::move(s)) {}

    auto save_current_term(std::uint64_t t) -> void {
        const std::lock_guard lock(_s->mu);
        refuse_if_full();
        _s->state.save_current_term(t);
    }
    auto load_current_term() -> std::uint64_t {
        const std::lock_guard lock(_s->mu);
        return _s->state.load_current_term();
    }
    auto save_voted_for(std::uint64_t n) -> void {
        const std::lock_guard lock(_s->mu);
        refuse_if_full();
        _s->state.save_voted_for(n);
    }
    auto load_voted_for() -> std::optional<std::uint64_t> {
        const std::lock_guard lock(_s->mu);
        return _s->state.load_voted_for();
    }
    auto append_log_entry(const log_entry_t& e) -> void {
        const std::lock_guard lock(_s->mu);
        refuse_if_full();
        _s->state.append_log_entry(e);
    }
    auto get_log_entry(std::uint64_t i) -> std::optional<log_entry_t> {
        const std::lock_guard lock(_s->mu);
        return _s->state.get_log_entry(i);
    }
    auto get_log_entries(std::uint64_t a, std::uint64_t b) -> std::vector<log_entry_t> {
        const std::lock_guard lock(_s->mu);
        return _s->state.get_log_entries(a, b);
    }
    auto get_last_log_index() -> std::uint64_t {
        const std::lock_guard lock(_s->mu);
        return _s->state.get_last_log_index();
    }
    auto truncate_log(std::uint64_t i) -> void {
        const std::lock_guard lock(_s->mu);
        _s->state.truncate_log(i);
    }
    auto save_snapshot(const snapshot_t& snap) -> void {
        const std::lock_guard lock(_s->mu);
        _s->state.save_snapshot(snap);
    }
    auto load_snapshot() -> std::optional<snapshot_t> {
        const std::lock_guard lock(_s->mu);
        return _s->state.load_snapshot();
    }
    auto delete_log_entries_before(std::uint64_t i) -> void {
        const std::lock_guard lock(_s->mu);
        _s->state.delete_log_entries_before(i);
    }

private:
    auto refuse_if_full() const -> void {
        if (_s->full) {
            throw std::system_error(ENOSPC, std::generic_category(), "raft log: device full");
        }
    }

    std::shared_ptr<shared_store> _s;
};

using sink_t = kh::StripeGroupSink<log_entry_t>;
using engine_t = kythira::append_sink_persistence<shared_engine, sink_t>;

// kh::StripeGroupStateMachine that counts get_state() calls, the copy a
// Raft snapshot or a read_state() makes under the node's mutex. Reads go
// through RaftLocalGroup's read barrier and must not add to it.
class counting_state_machine : public kh::StripeGroupStateMachine {
public:
    counting_state_machine() = default;
    counting_state_machine(std::shared_ptr<kh::StripeGroup> group,
                           std::shared_ptr<std::atomic<std::size_t>> copies)
        : kh::StripeGroupStateMachine{std::move(group)}, _copies{std::move(copies)} {}

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        if (_copies) {
            _copies->fetch_add(1);
        }
        return kh::StripeGroupStateMachine::get_state();
    }

private:
    std::shared_ptr<std::atomic<std::size_t>> _copies;
};

template<typename NodeId, typename Address> class preset_peer_discovery {
public:
    using node_id_type = NodeId;
    using address_type = Address;
    auto register_node(NodeId, Address) -> kythira::future_default<void> {
        return kythira::future_factory_default::makeFuture();
    }
    [[nodiscard]] auto find_peers(std::chrono::milliseconds) const
        -> kythira::future_default<std::vector<kythira::peer_info<NodeId, Address>>> {
        return kythira::future_factory_default::makeFuture(
            std::vector<kythira::peer_info<NodeId, Address>>{});
    }
};

struct group_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using raft_network_types = kythira::raft_simulator_network_types<std::string>;
    using network_client_type =
        kythira::simulator_network_client<raft_network_types, serializer_type,
                                          serialized_data_type>;
    using network_server_type =
        kythira::simulator_network_server<raft_network_types, serializer_type,
                                          serialized_data_type>;

    using persistence_engine_type = engine_t;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = counting_state_machine;
    using configuration_type = kythira::raft_configuration;

    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type>;
    using install_snapshot_response_type = kythira::install_snapshot_response<term_id_type>;

    using address_type = std::string;
    using peer_discovery_type = preset_peer_discovery<node_id_type, address_type>;
    using cluster_join_request_type = kythira::cluster_join_request<node_id_type, address_type>;
    using cluster_join_response_type = kythira::cluster_join_response<node_id_type, address_type>;

    using quorum_manager_type =
        kythira::no_op_quorum_manager<node_id_type, address_type, std::string>;
};

static_assert(kythira::raft_types<group_types>);
static_assert(kythira::describing_append_sink<sink_t, log_entry_t>);

using node_t = kythira::node<group_types>;
using sim_t = network_simulator::NetworkSimulator<group_types::raft_network_types>;

template<typename Pred>
inline auto wait_until(Pred pred,
                       std::chrono::milliseconds deadline = std::chrono::milliseconds{8000})
    -> bool {
    const auto start = std::chrono::steady_clock::now();
    while (!pred()) {
        if (std::chrono::steady_clock::now() - start > deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return true;
}

inline auto make_config() -> kythira::raft_configuration {
    kythira::raft_configuration cfg;
    cfg._election_timeout_min = std::chrono::milliseconds{80};
    cfg._election_timeout_max = std::chrono::milliseconds{160};
    cfg._heartbeat_interval = std::chrono::milliseconds{20};
    cfg._rpc_timeout = std::chrono::milliseconds{100};
    cfg._bootstrap_retry_interval = std::chrono::milliseconds{200};
    cfg._bootstrap_peer_find_timeout = std::chrono::milliseconds{100};
    cfg._commit_rule = kythira::commit_rule::all_in_sync;
    cfg._member_deadline = std::chrono::milliseconds{300};
    return cfg;
}

inline auto name(std::uint64_t id) -> std::string {
    return std::to_string(id);
}

struct member {
    kh::MemFileLayer files;  // the drive, kept across restarts
    std::shared_ptr<shared_store> log = std::make_shared<shared_store>();
    std::shared_ptr<kh::StripeGroup> group;
    // get_state() calls on this member's node, across restarts.
    std::shared_ptr<std::atomic<std::size_t>> state_copies =
        std::make_shared<std::atomic<std::size_t>>(0);
};

struct cluster {
    sim_t sim;
    std::array<member, max_members> members;
    std::vector<std::unique_ptr<node_t>> nodes;
    // Changes every node's Raft configuration from make_config() (leases,
    // timings), including nodes started later by restart().
    std::function<void(kythira::raft_configuration&)> tweak;
    // The groups' changed-region grain (StripeGroup::set_region_blocks):
    // small, so that a test column has several regions.
    std::uint32_t region_blocks;

    explicit cluster(std::function<void(kythira::raft_configuration&)> adjust = {},
                     std::uint32_t regions_of = 16)
        : tweak(std::move(adjust)), region_blocks(regions_of) {
        sim.start();
        kythira::cluster_configuration<std::uint64_t> initial{{1, 2, 3}, false, std::nullopt, {}};
        initial._witnesses = {witness_id};
        for (std::uint64_t id = 1; id <= max_members; ++id) {
            auto& m = members[id - 1];
            if (id == spare_id) {
                seed_learner(id);
                continue;
            }
            m.log->state.save_current_term(seed_term);
            m.log->state.save_snapshot(snapshot_t{._last_included_index = seed_index,
                                                  ._last_included_term = seed_term,
                                                  ._configuration = initial,
                                                  ._state_machine_state = {}});
            if (id != witness_id) {
                BOOST_REQUIRE(m.files.make_dir("/drive0").has_value());
                auto s = kh::BlockStore::create(m.files, store_dir,
                                                {group_id, id, column_blocks, block_size});
                BOOST_REQUIRE(s.has_value());
            }
        }
        heal();
        for (std::uint64_t id = 1; id <= max_members; ++id) {
            nodes.push_back(id == spare_id ? nullptr : make_node(id));
            if (nodes.back()) {
                nodes.back()->start();
            }
        }
    }
    ~cluster() {
        for (auto& n : std::ranges::reverse_view(nodes)) {
            if (n) {
                n->stop();
            }
        }
    }
    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    // Opens the member's group as khold_node would: the store, then the
    // unapplied entries' ranges marked suspect, then the node.
    auto make_node(std::uint64_t id) -> std::unique_ptr<node_t> {
        auto& m = members[id - 1];
        if (id == witness_id) {
            m.group = std::make_shared<kh::StripeGroup>(group_id, block_size);
            m.group->set_region_blocks(region_blocks);
        } else {
            auto s = kh::BlockStore::open(m.files, store_dir);
            BOOST_REQUIRE(s.has_value());
            m.group = std::make_shared<kh::StripeGroup>(group_id, std::move(*s));
            m.group->set_region_blocks(region_blocks);
            std::map<std::uint64_t, std::vector<std::byte>> unapplied;
            {
                const std::lock_guard lock(m.log->mu);
                const auto last = m.log->state.get_last_log_index();
                for (auto i = m.group->apply_mark() + 1; i <= last; ++i) {
                    auto e = m.log->state.get_log_entry(i);
                    if (e && e->type() == kythira::entry_type::normal) {
                        unapplied[i] = e->command();
                    }
                }
            }
            m.group->recover_suspect(unapplied);
        }
        auto net = sim.create_node(name(id));
        return std::make_unique<node_t>(kythira::node_config<group_types>{
            .node_id = id,
            .network_client = group_types::network_client_type{net, group_types::serializer_type{}},
            .network_server = group_types::network_server_type{net, group_types::serializer_type{}},
            .persistence = engine_t{shared_engine{m.log}, std::make_shared<sink_t>(m.group)},
            .logger = kythira::console_logger{kythira::log_level::error},
            .metrics = group_types::metrics_type{},
            .membership = group_types::membership_manager_type{},
            .state_machine = counting_state_machine{m.group, m.state_copies},
            .config = configured(),
            .self_address = name(id),
            .peer_discovery = preset_peer_discovery<std::uint64_t, std::string>{},
            .quorum_manager =
                group_types::quorum_manager_type{kythira::desired_topology<std::string>{
                    .groups = {{.group_id = "", .target_count = 10}}}}});
    }

    [[nodiscard]] auto configured() const -> kythira::raft_configuration {
        auto cfg = make_config();
        if (tweak) {
            tweak(cfg);
        }
        return cfg;
    }

    auto link(std::uint64_t a, std::uint64_t b, bool up) -> void {
        if (up) {
            sim.add_edge(name(a), name(b), network_simulator::NetworkEdge{});
            sim.add_edge(name(b), name(a), network_simulator::NetworkEdge{});
        } else {
            sim.remove_edge(name(a), name(b));
            sim.remove_edge(name(b), name(a));
        }
    }
    auto isolate(std::uint64_t id) -> void {
        for (std::uint64_t other = 1; other <= max_members; ++other) {
            if (other != id) {
                link(id, other, false);
            }
        }
    }
    auto heal() -> void {
        for (std::uint64_t a = 1; a <= max_members; ++a) {
            for (std::uint64_t b = a + 1; b <= max_members; ++b) {
                link(a, b, true);
            }
        }
    }

    // A member whose drive and log are new, a learner in its own eyes
    // until a configuration entry says otherwise, so it never campaigns
    // while it joins: the spare from the start, and a server a replica
    // moves back to after it left (rejoin).
    auto seed_learner(std::uint64_t id) -> void {
        auto& m = members[id - 1];
        kythira::cluster_configuration<std::uint64_t> joining{{1, 2, 3}, false, std::nullopt, {}};
        joining._witnesses = {witness_id};
        joining._learners = {id};
        m.log->state.save_current_term(seed_term);
        m.log->state.save_snapshot(snapshot_t{._last_included_index = seed_index,
                                              ._last_included_term = seed_term,
                                              ._configuration = joining,
                                              ._state_machine_state = {}});
        BOOST_REQUIRE(m.files.make_dir("/drive0").has_value());
        auto s =
            kh::BlockStore::create(m.files, store_dir, {group_id, id, column_blocks, block_size});
        BOOST_REQUIRE(s.has_value());
    }

    // Server `id` left the group (its node stopped); it comes back with a
    // wiped drive and log, as the controller's target for a replica.
    auto rejoin(std::uint64_t id) -> void {
        crash(id);
        std::destroy_at(&members[id - 1]);  // the drive is not assignable
        std::construct_at(&members[id - 1]);
        seed_learner(id);
        nodes[id - 1] = make_node(id);
        nodes[id - 1]->start();
    }

    // Starts the spare's node (see spare_id).
    auto add_spare() -> void {
        if (!nodes[spare_id - 1]) {
            nodes[spare_id - 1] = make_node(spare_id);
            nodes[spare_id - 1]->start();
        }
    }

    auto crash(std::uint64_t id) -> void {
        if (nodes[id - 1]) {
            nodes[id - 1]->stop();
            nodes[id - 1].reset();
        }
        members[id - 1].group.reset();
    }
    // A process restart (power_loss: the drive also loses unsynced writes).
    auto restart(std::uint64_t id, std::optional<std::uint64_t> power_loss = std::nullopt) -> void {
        crash(id);
        if (power_loss) {
            members[id - 1].files.crash(*power_loss);
        }
        nodes[id - 1] = make_node(id);
        nodes[id - 1]->start();
    }

    auto tick() -> void {
        for (auto& n : nodes) {
            if (n) {
                n->check_election_timeout();
                n->check_heartbeat_timeout();
            }
        }
    }
    auto run(std::chrono::milliseconds d) -> void {
        const auto end = std::chrono::steady_clock::now() + d;
        while (std::chrono::steady_clock::now() < end) {
            tick();
            for (auto& n : nodes) {
                if (n && n->is_leader()) {
                    BOOST_REQUIRE_MESSAGE(n->get_node_id() != witness_id,
                                          "a witness became leader");
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
    }
    auto leader() -> node_t* {
        for (auto& n : nodes) {
            if (n && n->is_leader()) {
                return n.get();
            }
        }
        return nullptr;
    }
    auto elect(std::chrono::milliseconds deadline = std::chrono::milliseconds{8000}) -> node_t* {
        node_t* l = nullptr;
        wait_until(
            [&] {
                tick();
                l = leader();
                return l != nullptr;
            },
            deadline);
        return l;
    }

    // Submits `command` through `leader`, ticking while it waits.
    auto submit(node_t& l, const std::vector<std::byte>& command,
                std::chrono::milliseconds timeout = std::chrono::milliseconds{3000}) -> bool {
        auto f = l.submit_command(command, timeout);
        const auto end =
            std::chrono::steady_clock::now() + timeout + std::chrono::milliseconds{500};
        while (!f.isReady()) {
            if (std::chrono::steady_clock::now() > end) {
                return false;
            }
            tick();
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
        try {
            std::move(f).get();
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    // The last index and term of member `id`'s log.
    auto log_tail(std::uint64_t id) -> std::pair<std::uint64_t, std::uint64_t> {
        auto& log = *members[id - 1].log;
        const std::lock_guard lock(log.mu);
        const auto last = log.state.get_last_log_index();
        if (const auto e = log.state.get_log_entry(last)) {
            return {last, e->term()};
        }
        // Nothing past a snapshot: its last entry is the tail.
        if (const auto snap = log.state.load_snapshot()) {
            return {snap->last_included_index(), snap->last_included_term()};
        }
        return {last, 0};
    }

    // Every normal entry member `id` stores past the seed.
    auto stored_commands(std::uint64_t id) -> std::vector<kh::GroupCommand> {
        auto& log = *members[id - 1].log;
        const std::lock_guard lock(log.mu);
        std::vector<kh::GroupCommand> out;
        const auto last = log.state.get_last_log_index();
        for (std::uint64_t i = seed_index + 1; i <= last; ++i) {
            auto e = log.state.get_log_entry(i);
            if (e && e->type() == kythira::entry_type::normal) {
                auto c = kh::decode_command(e->command(), block_size);
                BOOST_REQUIRE(c.has_value());
                out.push_back(*c);
            }
        }
        return out;
    }

    auto read(std::uint64_t id, std::uint64_t lba, std::size_t n) -> std::vector<std::byte> {
        std::vector<std::byte> out(n * block_size);
        std::vector<std::uint32_t> crcs(n);
        auto bad = members[id - 1].group->read(lba, out, crcs);
        BOOST_REQUIRE(bad.has_value());
        BOOST_CHECK(bad->empty());
        return out;
    }
};

}  // namespace khold_raft_group
