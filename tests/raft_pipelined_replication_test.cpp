// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Pipelined replication (raft_configuration::max_appends_in_flight).
//
// With a window of 1, the default, the leader keeps one entry-carrying
// AppendEntries in flight per follower and a deep queue of writes waits a
// round trip per batch. With a larger window it sends the next batch, built
// from where the previous one ends, without waiting for its reply. These
// cases drive a leader, node 1 of {1, 2, 3}, against two followers the test
// plays itself: each keeps only its last log index, holds every batch until
// the test answers it, and takes a batch only when its previous index is one
// it already holds, as a real follower does. Answering newest first is a
// transport that reorders requests: every batch past the first is refused,
// and the leader must still replicate everything without backing
// next_index off or falling back to a snapshot.
#define BOOST_TEST_MODULE raft_pipelined_replication_test
#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/persistence.hpp>
#include <raft/raft.hpp>
#include <raft/test_state_machine.hpp>

#include "raft_khold_cluster.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>

#endif
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <random>
#include <set>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("raft_pipelined_replication_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

namespace {

using memory_engine_t =
    kythira::memory_persistence_engine<std::uint64_t, std::uint64_t, std::uint64_t>;
using snapshot_t = memory_engine_t::snapshot_t;
using sm_t = kythira::test_key_value_state_machine<std::uint64_t>;
using ae_request_t = kythira::append_entries_request<>;
using ae_response_t = kythira::append_entries_response<>;
using rv_response_t = kythira::request_vote_response<>;

constexpr std::uint64_t k_snapshot_index = 10;
constexpr std::uint64_t k_seed_term = 1;
constexpr auto k_tick = std::chrono::milliseconds{2};

/// A batch a follower holds until the test answers it.
struct held_batch {
    std::uint64_t target;
    std::uint64_t term;
    std::uint64_t prev;
    std::uint64_t count;
    kythira::promise_default<ae_response_t> promise;
};

/// Both followers: their last log index, the batches they hold, and what
/// the leader sent.
struct followers {
    std::mutex mu;
    std::map<std::uint64_t, std::uint64_t> last{{2, k_snapshot_index}, {3, k_snapshot_index}};
    std::vector<held_batch> held;
    std::map<std::uint64_t, std::size_t> max_held;
    std::size_t refused{0};  ///< Batches (not heartbeats) refused.
    std::size_t snapshots{0};
    /// Each follower's batches, by previous index, in the order they went.
    std::map<std::uint64_t, std::vector<std::uint64_t>> sent_prev;

    /// What a follower with `last` answers a request from `prev` with
    /// `count` entries; updates `last`. Caller holds `mu`.
    auto take(std::uint64_t target, std::uint64_t term, std::uint64_t prev, std::uint64_t count)
        -> ae_response_t {
        auto& l = last[target];
        if (prev > l) {
            if (count != 0) {
                ++refused;
            }
            return ae_response_t{._term = term,
                                 ._success = false,
                                 ._conflict_index = l + 1,
                                 ._conflict_term = std::nullopt};
        }
        l = std::max(l, prev + count);
        return ae_response_t{._term = term,
                             ._success = true,
                             ._conflict_index = std::nullopt,
                             ._conflict_term = std::nullopt};
    }

    /// Answer every held batch, oldest first or newest first.
    auto answer_all(bool newest_first) -> void {
        std::vector<held_batch> batch;
        {
            const std::lock_guard lock(mu);
            batch.swap(held);
        }
        if (newest_first) {
            std::reverse(batch.begin(), batch.end());
        }
        for (auto& b : batch) {
            ae_response_t response;
            {
                const std::lock_guard lock(mu);
                response = take(b.target, b.term, b.prev, b.count);
            }
            b.promise.setValue(response);
        }
    }
};

/// Votes are granted; heartbeats are answered at once; batches are held.
class pipeline_client {
public:
    explicit pipeline_client(std::shared_ptr<followers> f) : _f(std::move(f)) {}

    template<typename Request>
    auto send_request_vote(std::uint64_t, const Request& request, std::chrono::milliseconds)
        -> kythira::future_default<rv_response_t> {
        return kythira::future_factory_default::makeFuture(
            rv_response_t{._term = request.term(), ._vote_granted = true});
    }
    template<typename Request>
    auto send_append_entries(std::uint64_t target, const Request& request,
                             std::chrono::milliseconds) -> kythira::future_default<ae_response_t> {
        const std::lock_guard lock(_f->mu);
        if (request.entries().empty()) {
            return kythira::future_factory_default::makeFuture(
                _f->take(target, request.term(), request.prev_log_index(), 0));
        }
        _f->sent_prev[target].push_back(request.prev_log_index());
        auto& b = _f->held.emplace_back(held_batch{.target = target,
                                                   .term = request.term(),
                                                   .prev = request.prev_log_index(),
                                                   .count = request.entries().size(),
                                                   .promise = {}});
        auto future = b.promise.getFuture();
        const auto n = static_cast<std::size_t>(
            std::count_if(_f->held.begin(), _f->held.end(),
                          [&](const held_batch& h) { return h.target == target; }));
        _f->max_held[target] = std::max(_f->max_held[target], n);
        return future;
    }
    template<typename Request>
    auto send_install_snapshot(std::uint64_t, const Request&, std::chrono::milliseconds)
        -> kythira::future_default<kythira::install_snapshot_response<>> {
        {
            const std::lock_guard lock(_f->mu);
            ++_f->snapshots;
        }
        return kythira::future_factory_default::makeExceptionalFuture<
            kythira::install_snapshot_response<>>(
            std::make_exception_ptr(std::runtime_error("pipeline_client: no snapshots")));
    }

private:
    std::shared_ptr<followers> _f;
};

class null_server {
public:
    template<typename F> auto register_request_vote_handler(F) -> void {}
    template<typename F> auto register_append_entries_handler(F) -> void {}
    template<typename F> auto register_install_snapshot_handler(F) -> void {}
    auto start() -> void { _running = true; }
    auto stop() -> void { _running = false; }
    [[nodiscard]] auto is_running() const -> bool { return _running; }

private:
    bool _running{false};
};

template<typename NodeId, typename Address> class empty_peer_discovery {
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

struct test_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using network_client_type = pipeline_client;
    using network_server_type = null_server;

    using persistence_engine_type = memory_engine_t;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = sm_t;
    using configuration_type = kythira::raft_configuration;

    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type>;
    using request_vote_response_type = rv_response_t;
    using append_entries_request_type = ae_request_t;
    using append_entries_response_type = ae_response_t;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type>;
    using install_snapshot_response_type = kythira::install_snapshot_response<term_id_type>;

    using address_type = std::string;
    using peer_discovery_type = empty_peer_discovery<node_id_type, address_type>;
    using cluster_join_request_type = kythira::cluster_join_request<node_id_type, address_type>;
    using cluster_join_response_type = kythira::cluster_join_response<node_id_type, address_type>;
};

using node_t = kythira::node<test_types>;

/// Node 1 of {1, 2, 3}, restarted at term 1 from a snapshot through 10, one
/// entry per AppendEntries so every command is its own batch.
auto make_node(const std::shared_ptr<followers>& f, std::size_t window, std::size_t max_entries = 1)
    -> std::unique_ptr<node_t> {
    memory_engine_t engine;
    engine.save_current_term(k_seed_term);
    sm_t sm;
    engine.save_snapshot(snapshot_t{
        ._last_included_index = k_snapshot_index,
        ._last_included_term = k_seed_term,
        ._configuration =
            kythira::cluster_configuration<std::uint64_t>{{1, 2, 3}, false, std::nullopt},
        ._state_machine_state = sm.get_state()});

    kythira::raft_configuration cfg;
    cfg._election_timeout_min = std::chrono::milliseconds{2000};
    cfg._election_timeout_max = std::chrono::milliseconds{4000};
    cfg._heartbeat_interval = std::chrono::milliseconds{50};
    cfg._rpc_timeout = std::chrono::milliseconds{2000};
    cfg._max_entries_per_append = max_entries;
    cfg._max_appends_in_flight = window;
    return std::make_unique<node_t>(kythira::node_config<test_types>{
        .node_id = 1,
        .network_client = pipeline_client{f},
        .network_server = null_server{},
        .persistence = std::move(engine),
        .logger = kythira::console_logger{kythira::log_level::error},
        .metrics = test_types::metrics_type{},
        .membership = test_types::membership_manager_type{},
        .config = cfg,
        .self_address = "1",
        .peer_discovery = empty_peer_discovery<std::uint64_t, std::string>{}});
}

auto elect(node_t& node, followers& f) -> void {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (!node.is_leader() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
        node.check_election_timeout();
    }
    BOOST_REQUIRE(node.is_leader());
    // Settle whatever the new term appended (its no-op) before counting.
    const auto settle = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (std::chrono::steady_clock::now() < settle &&
           (node.match_index_of(2).value_or(0) < node.last_log_index() ||
            node.match_index_of(3).value_or(0) < node.last_log_index())) {
        f.answer_all(false);
        node.replicate_to_followers_if_due();
        std::this_thread::sleep_for(k_tick);
    }
    const std::lock_guard lock(f.mu);
    f.max_held.clear();
    f.sent_prev.clear();
    f.refused = 0;
}

/// Submit `n` commands while both followers hold every batch, ticking as a
/// host does, and return their futures.
auto submit_held(node_t& node, std::size_t n) {
    std::vector<decltype(node.submit_command({}, std::chrono::seconds{1}))> futures;
    for (std::size_t i = 0; i < n; ++i) {
        futures.push_back(
            node.submit_command(sm_t::make_put_command("k" + std::to_string(i), std::to_string(i)),
                                std::chrono::seconds{30}));
        node.replicate_to_followers_if_due();
        std::this_thread::sleep_for(k_tick);
    }
    return futures;
}

/// Answer and tick until both followers hold the leader's whole log.
auto drain(node_t& node, followers& f, bool newest_first) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
    while (std::chrono::steady_clock::now() < deadline) {
        const auto last = node.last_log_index();
        if (node.match_index_of(2).value_or(0) == last &&
            node.match_index_of(3).value_or(0) == last) {
            return true;
        }
        f.answer_all(newest_first);
        node.replicate_to_followers_if_due();
        std::this_thread::sleep_for(k_tick);
    }
    return false;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(raft_pipelined_replication)

// The default window sends one batch and waits for it, whatever the queue.
BOOST_AUTO_TEST_CASE(a_window_of_one_keeps_one_batch_in_flight, *boost::unit_test::timeout(60)) {
    auto f = std::make_shared<followers>();
    auto node = make_node(f, 1);
    node->start();
    elect(*node, *f);
    auto futures = submit_held(*node, 12);
    {
        const std::lock_guard lock(f->mu);
        BOOST_TEST(f->max_held[2] == 1U);
        BOOST_TEST(f->max_held[3] == 1U);
    }
    BOOST_REQUIRE(drain(*node, *f, false));
    for (auto& fut : futures) {
        BOOST_TEST(fut.wait(std::chrono::seconds{5}));
    }
    node->stop();
}

// A window of four sends four batches back to back, each from where the
// one before it ends, before any reply comes back.
BOOST_AUTO_TEST_CASE(a_window_of_four_sends_four_contiguous_batches,
                     *boost::unit_test::timeout(60)) {
    auto f = std::make_shared<followers>();
    auto node = make_node(f, 4);
    node->start();
    elect(*node, *f);
    const auto base = node->last_log_index();
    auto futures = submit_held(*node, 12);
    {
        const std::lock_guard lock(f->mu);
        BOOST_TEST(f->max_held[2] == 4U);
        BOOST_TEST(f->max_held[3] == 4U);
        for (const auto target : {2U, 3U}) {
            // Sorted: the leader builds batches under its lock but hands
            // them to the transport after releasing it, so two sends from
            // different threads can reach the transport in either order.
            auto prevs = f->sent_prev[target];
            std::sort(prevs.begin(), prevs.end());
            BOOST_REQUIRE(prevs.size() == 4U);
            for (std::size_t i = 0; i < prevs.size(); ++i) {
                BOOST_TEST(prevs[i] == base + i);
            }
        }
    }
    BOOST_REQUIRE(drain(*node, *f, false));
    for (auto& fut : futures) {
        BOOST_TEST(fut.wait(std::chrono::seconds{5}));
    }
    {
        // A few batches can still be refused: see the sort above, the same
        // race reorders sends made while replies come back.
        const std::lock_guard lock(f->mu);
        BOOST_TEST_MESSAGE("in order: refused " << f->refused);
        BOOST_TEST(f->snapshots == 0U);
    }
    node->stop();
}

// Replies newest first: every pipelined batch is refused because its
// previous entry has not arrived yet. The leader resends them and still
// replicates everything, with no snapshot.
// Only a full batch has another sent behind it: twelve commands, with room
// for a hundred in one batch, go as one batch while it is in flight and as
// one more after its reply, however wide the window. Sending each few
// entries at once, as they came, made a request of every one of them.
BOOST_AUTO_TEST_CASE(a_batch_that_is_not_full_has_nothing_sent_behind_it,
                     *boost::unit_test::timeout(60)) {
    auto f = std::make_shared<followers>();
    auto node = make_node(f, 4, 100);
    node->start();
    elect(*node, *f);
    auto futures = submit_held(*node, 12);
    {
        const std::lock_guard lock(f->mu);
        BOOST_TEST(f->max_held[2] == 1U);
        BOOST_TEST(f->max_held[3] == 1U);
    }
    BOOST_REQUIRE(drain(*node, *f, false));
    for (auto& fut : futures) {
        BOOST_TEST(fut.wait(std::chrono::seconds{5}));
    }
    node->stop();
}

BOOST_AUTO_TEST_CASE(reordered_replies_still_replicate_everything, *boost::unit_test::timeout(60)) {
    auto f = std::make_shared<followers>();
    auto node = make_node(f, 4);
    node->start();
    elect(*node, *f);
    auto futures = submit_held(*node, 24);
    BOOST_REQUIRE(drain(*node, *f, true));
    for (auto& fut : futures) {
        BOOST_TEST(fut.wait(std::chrono::seconds{5}));
    }
    {
        const std::lock_guard lock(f->mu);
        BOOST_TEST_MESSAGE("reordered: refused " << f->refused);
        BOOST_TEST(f->refused > 0U);
        BOOST_TEST(f->snapshots == 0U);
    }
    node->stop();
}

// A whole cluster over the network simulator, with latency and lossy links:
// many writes in flight at once, pipelined 8 deep one entry per batch. Every
// write that is acknowledged is held by both data replicas, and the replicas
// apply the same commands in the same order, each once.
BOOST_AUTO_TEST_CASE(a_lossy_cluster_applies_every_acknowledged_write_once_in_order,
                     *boost::unit_test::timeout(120)) {
    namespace rk = raft_khold_cluster;
    rk::cluster c{rk::cluster::default_config(), [](kythira::raft_configuration& cfg) {
                      cfg._commit_rule = kythira::commit_rule::all_in_sync;
                      cfg._member_deadline = std::chrono::milliseconds{150};
                      cfg._max_entries_per_append = 1;
                      cfg._max_appends_in_flight = 8;
                  }};
    auto* leader = c.elect();
    BOOST_REQUIRE(leader != nullptr);

    std::mt19937_64 rng(0x70697065ULL);
    auto lossy = [&] {
        for (std::uint64_t a = 1; a <= 3; ++a) {
            for (std::uint64_t b = 1; b <= 3; ++b) {
                if (a != b) {
                    c.sim.add_edge(rk::name(a), rk::name(b),
                                   network_simulator::NetworkEdge{
                                       std::chrono::milliseconds{1 + (rng() % 4)}, 0.95});
                }
            }
        }
    };
    lossy();

    using future_t = decltype(leader->submit_command(rk::command(0), std::chrono::seconds{1}));
    std::vector<std::pair<int, future_t>> writes;
    int next = 0;
    for (int burst = 0; burst < 8; ++burst) {
        if (auto* l = c.leader()) {
            for (int k = 0; k < 12; ++k) {
                const int i = next++;
                writes.emplace_back(i, l->submit_command(rk::command(i), std::chrono::seconds{4}));
            }
        }
        c.run(std::chrono::milliseconds{60});
        lossy();
    }
    c.heal();

    std::vector<int> acknowledged;
    for (auto& [i, f] : writes) {
        if (rk::settle(c, std::move(f), std::chrono::seconds{8}).value_or(false)) {
            acknowledged.push_back(i);
        }
    }
    BOOST_TEST_MESSAGE("lossy cluster: " << acknowledged.size() << " of " << writes.size()
                                         << " writes acknowledged");
    // A write can fail when its leader loses an election on the lossy
    // links; nearly all must commit.
    BOOST_TEST(acknowledged.size() * 10 >= writes.size() * 9);

    // Once quiet, the data replicas applied the same commands in the same
    // order, none twice.
    c.run(std::chrono::milliseconds{500});
    // Once quiet, the leader has both data replicas caught up.
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    BOOST_TEST(rk::wait_until([&] {
        c.tick();
        return l->match_index_of(1).value_or(0) == l->last_log_index() &&
               l->match_index_of(2).value_or(0) == l->last_log_index();
    }));
    // Once quiet, both data replicas hold every acknowledged write.
    for (const int a : acknowledged) {
        for (const std::uint64_t d : {1U, 2U}) {
            BOOST_TEST_INFO("write " << a << " data replica " << d);
            BOOST_TEST(c.sinks[d - 1]->holds(rk::command(a)));
        }
    }

    std::vector<std::vector<std::byte>> one;
    std::vector<std::vector<std::byte>> two;
    {
        const std::lock_guard lock(c.applied[0]->mu);
        one = c.applied[0]->commands;
    }
    {
        const std::lock_guard lock(c.applied[1]->mu);
        two = c.applied[1]->commands;
    }
    const auto common = std::min(one.size(), two.size());
    BOOST_TEST(common > 0U);
    for (std::size_t i = 0; i < common; ++i) {
        BOOST_TEST_INFO("applied position " << i);
        BOOST_TEST((one[i] == two[i]));
    }
    for (const auto* applied : {&one, &two}) {
        std::set<std::vector<std::byte>> seen;
        for (const auto& cmd : *applied) {
            if (cmd.size() == rk::payload_size) {
                BOOST_TEST(seen.insert(cmd).second);
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
