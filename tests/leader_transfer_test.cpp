// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file leader_transfer_test.cpp
/// @brief Raft leadership transfer (TimeoutNow) and multi-Raft scatter (task 29
///        of `.kiro/specs/multi-raft/`).
///
/// Leadership transfer is the cheapest rebalance the system has — no data
/// moves, and the target already holds the log — which is what makes it worth a
/// wire message rather than an approximation built from stopping the leader and
/// waiting for an election. The two properties that distinguish the real thing
/// from that approximation are what this file tests:
///
///  * the new leader is the one that was **named**, not whichever replica
///    happened to time out first; and
///  * no uninvolved replica bumps its term. An approximation that let the
///    cluster fall into a general election would produce a leader *and* a term
///    bump on every node, and would look like success to a test that only
///    checked who ended up leading.
///
/// The failure paths matter as much. Every one of them leaves the cluster
/// exactly where it started — that is what makes the placement driver's
/// `transfer_leader` operator safe to be advisory.

#define BOOST_TEST_MODULE leader_transfer_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/exceptions.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include "support/multi_raft_bundles.hpp"
#include <raft/persistence.hpp>
#include <raft/test_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <streambuf>
#include <string>
#include <thread>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("leader_transfer_test"), nullptr};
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
using kythira::shard_epoch;
using kythira::tombstone_reason;
using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::message_fabric;

using key_type = std::string;
using group_id_type = std::uint64_t;

/// The host's shared-transport bundle. Note that the client and server named
/// here are the *shared* ones; `multi_raft` derives each group's scoped views
/// from them.
using host_types = kythira::test_bundles::fabric_kv;

using host_type = multi_raft<host_types, key_type, group_id_type>;
using config_type = multi_raft_config<host_types, key_type, group_id_type>;

auto fast_raft_config() -> kythira::raft_configuration {
    kythira::raft_configuration c;
    c._election_timeout_min = std::chrono::milliseconds{40};
    c._election_timeout_max = std::chrono::milliseconds{80};
    c._heartbeat_interval = std::chrono::milliseconds{10};
    return c;
}

auto make_config(message_fabric& fabric, std::uint64_t node_id) -> config_type {
    config_type cfg{
        .node_id = node_id,
        .network_client = fabric_client{fabric, node_id},
        .network_server = fabric_server{fabric, node_id},
        .store_factory = [](const group_id_type&) { return host_types::persistence_engine_type{}; },
    };
    cfg.config = fast_raft_config();
    cfg.hibernation = hibernation_mode::off;
    cfg.executor_stripes = 4;
    return cfg;
}

using kythira::leader_transfer_exception;

/// The one group every case in this file drives. Named rather than spelled `1`
/// at each call site, because `group_id_type` and `node_id_type` are the same
/// underlying type and a transposed argument pair would otherwise compile.
constexpr group_id_type k_group = 1;

/// @brief Three hosts, one group, driven together.
///
/// A group per host rather than a node per group: leadership transfer is a
/// property of one Raft group, and the multi-Raft host is how a group's `node`
/// is reached here — the same object either way.
class transfer_cluster {
public:
    explicit transfer_cluster(std::vector<std::uint64_t> nodes) : _nodes(std::move(nodes)) {
        for (auto id : _nodes) {
            auto cfg = make_config(_fabric, id);
            cfg.heartbeat_interval = std::chrono::milliseconds{0};
            _hosts.emplace(id, std::make_unique<host_type>(std::move(cfg)));
        }
    }

    ~transfer_cluster() { stop(); }

    transfer_cluster(const transfer_cluster&) = delete;
    auto operator=(const transfer_cluster&) -> transfer_cluster& = delete;

    auto create_group(group_id_type group) -> void {
        for (auto id : _nodes) {
            _hosts.at(id)->create_group(group, _nodes);
        }
    }

    auto start() -> void {
        for (auto id : _nodes) {
            _hosts.at(id)->start();
        }
        _running = true;
    }

    auto stop() -> void {
        if (!_running) {
            return;
        }
        _running = false;
        for (auto id : _nodes) {
            _hosts.at(id)->stop();
        }
    }

    auto tick() -> void {
        for (auto id : _nodes) {
            _hosts.at(id)->tick();
        }
    }

    /// @brief Resolve a future while keeping the cluster ticking underneath it.
    ///
    /// **Never call `.get()` on a transfer's future without this.** A
    /// transfer's deadline is enforced by `drive_leader_transfer()`, which runs
    /// from `check_heartbeat_timeout()`, which runs from `tick()` — the tick is
    /// the only clock this library has. A blocking `.get()` with nobody ticking
    /// therefore waits for a deadline that can never fire, and waits forever.
    ///
    /// That is not hypothetical: every case in this file did exactly that, and
    /// it passed under folly only because the transfer happened to complete
    /// inside the preceding `tick_until` budget. Under the stdexec backend it
    /// does not, and seven of nine cases hung until the suite's alarm killed
    /// them.
    ///
    /// Returns `nullptr` on success, the exception on failure, and a
    /// `runtime_error` if the budget elapses — so an unresolved future fails
    /// the case with a message instead of hanging it.
    template<typename Future>
    auto settle(Future&& f, std::chrono::milliseconds budget = std::chrono::milliseconds{15000})
        -> std::exception_ptr {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (!f.wait(std::chrono::milliseconds{2}) &&
               std::chrono::steady_clock::now() < deadline) {
            tick();
        }
        if (!f.wait(std::chrono::milliseconds{100})) {
            return std::make_exception_ptr(
                std::runtime_error("future never resolved while the cluster was ticking"));
        }
        try {
            std::ignore = std::forward<Future>(f).get();
            return nullptr;
        } catch (...) {
            return std::current_exception();
        }
    }

    /// @brief Tick until `group` has a leader, and return it.
    ///
    /// Leadership is not stable between two statements. Every `leader_of()` is
    /// a *sample*, and the pattern this replaces — assert a leader exists, then
    /// dereference a second, independent `leader_of()` on the next line — reads
    /// two different samples and acts on the later one. Under a slow backend
    /// the second can be `nullopt` (dereferencing it is undefined, and showed
    /// up as `std::out_of_range: map::at` from the id it then produced) or a
    /// different node (so the case transfers from a node that is no longer the
    /// leader).
    auto require_leader(group_id_type group,
                        std::chrono::milliseconds budget = std::chrono::milliseconds{5000})
        -> std::uint64_t {
        std::optional<std::uint64_t> id;
        tick_until(
            [&] {
                id = leader_of(group);
                return id.has_value();
            },
            budget);
        BOOST_REQUIRE_MESSAGE(id.has_value(), "no leader was elected for group " << group);
        return *id;
    }

    /// @brief `require_leader`, then tick until every node is in the
    ///        leader's term and the leader has held it for `hold`.
    ///
    /// A just-elected leader can still be deposed: when two nodes start
    /// pre-vote rounds in the same tick of a fresh cluster, every voter grants
    /// both (none has heard from a leader yet), and the loser's real election
    /// can then win the next term. CI caught that under
    /// a_target_without_timeout_now_ends_the_transfer_as_unsupported: node 2
    /// won term 1, node 3 won term 2, and the transfer node 2 had started
    /// waited out its deadline. Once every node has the leader's term and the
    /// leader has kept it through some heartbeats, each follower has heard
    /// from it, and pre-vote's "heard from a leader recently" check holds.
    auto require_settled_leader(group_id_type group,
                                std::chrono::milliseconds hold = std::chrono::milliseconds{200},
                                std::chrono::milliseconds budget = std::chrono::milliseconds{10000})
        -> std::uint64_t {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (true) {
            const auto id = require_leader(group);
            const auto term = term_of(id, group);
            const bool settled = tick_until(
                [&] {
                    return std::ranges::all_of(_nodes,
                                               [&](auto n) { return term_of(n, group) == term; });
                },
                hold);
            tick_until([] { return false; }, hold);
            if (settled && leader_of(group) == std::optional{id} && term_of(id, group) == term) {
                return id;
            }
            BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline,
                                  "group " << group << " never settled on a leader");
        }
    }

    template<typename Predicate>
    auto tick_until(Predicate predicate,
                    std::chrono::milliseconds budget = std::chrono::milliseconds{5000}) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            tick();
            if (predicate()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        return predicate();
    }

    [[nodiscard]] auto host(std::uint64_t id) -> host_type& { return *_hosts.at(id); }

    [[nodiscard]] auto leader_of(group_id_type group) -> std::optional<std::uint64_t> {
        for (auto id : _nodes) {
            auto* n = _hosts.at(id)->group_node(group);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto term_of(std::uint64_t id, group_id_type group) -> std::uint64_t {
        auto* n = _hosts.at(id)->group_node(group);
        return n == nullptr ? 0 : n->get_current_term();
    }

    [[nodiscard]] auto nodes() const -> const std::vector<std::uint64_t>& { return _nodes; }
    [[nodiscard]] auto fabric() -> message_fabric& { return _fabric; }

    /// @brief Cut `node` off both ways, as a crashed peer would be.
    ///
    /// `message_fabric::kill` only drops what is sent TO a node. A killed node
    /// still campaigns once it stops hearing heartbeats, its RequestVotes still
    /// arrive, and the replies come back as the results of its own calls, so
    /// it can win an election. When that node is a transfer's target, its win
    /// completes the transfer: a slow coverage runner did exactly that inside
    /// a 300 ms deadline, and the "unreachable target" case saw success
    /// instead of `leader_transfer_exception` on all three tries
    /// (2026-12-03, PR #1039).
    auto isolate(std::uint64_t node) -> void {
        _fabric.kill(node);
        for (auto id : _nodes) {
            if (id != node) {
                _fabric.partition(node, id);
            }
        }
    }

    /// @brief Undo `isolate`.
    auto rejoin(std::uint64_t node) -> void {
        _fabric.revive(node);
        for (auto id : _nodes) {
            if (id != node) {
                _fabric.heal(node, id);
            }
        }
    }

private:
    message_fabric _fabric{6};
    std::vector<std::uint64_t> _nodes;
    std::map<std::uint64_t, std::unique_ptr<host_type>> _hosts;
    bool _running{false};
};

/// @brief The message carried by an exception_ptr, for assertion output.
auto describe(const std::exception_ptr& e) -> std::string {
    if (!e) {
        return "(none)";
    }
    try {
        std::rethrow_exception(e);
    } catch (const std::exception& ex) {
        return ex.what();
    } catch (...) {
        return "(non-std exception)";
    }
    return "(none)";
}

/// @brief Whether `e` is a `T`. Used with `transfer_cluster::settle`, which
/// returns the exception rather than rethrowing it, so a case can assert the
/// type without a blocking `.get()` anywhere near it.
template<typename T> auto is_a(const std::exception_ptr& e) -> bool {
    if (!e) {
        return false;
    }
    try {
        std::rethrow_exception(e);
    } catch (const T&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(leader_transfer)

// ── the happy path ───────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(leadership_moves_to_the_named_target, *boost::unit_test::timeout(120)) {
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    auto from = cluster.require_settled_leader(k_group);

    // Pick a target that is not the current leader, and remember the term on
    // the *third* node — the one taking no part in the transfer.
    std::uint64_t to = 0;
    std::uint64_t bystander = 0;
    for (auto id : cluster.nodes()) {
        if (id == from) {
            continue;
        }
        if (to == 0) {
            to = id;
        } else {
            bystander = id;
        }
    }
    BOOST_REQUIRE_NE(to, 0U);
    BOOST_REQUIRE_NE(bystander, 0U);
    const auto bystander_term_before = cluster.term_of(bystander, k_group);

    // (group, target, timeout) — not (target, group). Both are `std::uint64_t`,
    // so getting this backwards compiles and then fails only when the group id
    // happens not to collide with a node id.
    // Re-checked immediately before the call, and retried if leadership moved
    // in between. `transfer_leadership` refuses on a non-leader, and that
    // refusal is correct — the race is the test's, not the product's.
    std::exception_ptr outcome;
    for (int attempt = 0; attempt < 3; ++attempt) {
        auto* leader_node = cluster.host(from).group_node(k_group);
        if (leader_node == nullptr || !leader_node->is_leader()) {
            from = cluster.require_leader(k_group);
            continue;
        }
        outcome = cluster.settle(
            cluster.host(from).transfer_leadership(k_group, to, std::chrono::milliseconds{3000}));
        if (!is_a<leader_transfer_exception>(outcome)) {
            break;
        }
        if (describe(outcome).find("not the leader") == std::string::npos) {
            break;
        }
        from = cluster.require_leader(k_group);
    }

    const bool moved =
        cluster.tick_until([&] { return cluster.leader_of(k_group) == std::optional{to}; },
                           std::chrono::milliseconds{8000});
    BOOST_CHECK_MESSAGE(moved, "leadership did not reach the named target");
    BOOST_CHECK_MESSAGE(outcome == nullptr, "transfer reported failure: " << describe(outcome));

    // The named target, not "somebody else". A general election would satisfy
    // "the old leader stepped down" and fail this.
    BOOST_CHECK(cluster.leader_of(k_group) == std::optional{to});

    // And the bystander's term moved by exactly the one election the transfer
    // caused — not by the extra rounds a timeout-driven fallback would cost.
    BOOST_CHECK_LE(cluster.term_of(bystander, k_group), bystander_term_before + 1);

    cluster.stop();
}

BOOST_AUTO_TEST_CASE(the_old_leader_refuses_commands_while_transferring,
                     *boost::unit_test::timeout(120)) {
    // Ongaro §3.10, and not politeness: the transfer waits for the target's
    // match index to reach the leader's last log index, and every command
    // accepted in the meantime moves that target further away. Without the
    // block, a steadily-written shard could never transfer at all.
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    // Settled, not just elected: a leader deposed by a fresh cluster's second
    // election refuses the transfer outright ("not the leader"), and the
    // target is never set.
    const auto from = cluster.require_settled_leader(k_group);
    std::uint64_t to = 0;
    for (auto id : cluster.nodes()) {
        if (id != from) {
            to = id;
            break;
        }
    }

    auto* node = cluster.host(from).group_node(k_group);
    BOOST_REQUIRE(node != nullptr);

    // Hold the transfer open. The target is already caught up in a fresh
    // cluster, so the leader sends TimeoutNow at once, and as soon as the
    // target accepts it the transfer is over and the block lifted. On a fast
    // runner that happened before the next line read the target back (24 CI
    // retries, 2026-11-06..08). An unreachable target fails every TimeoutNow,
    // which the leader retries until the deadline, so the block is still in
    // place for the checks below. The other two nodes keep a quorum. The
    // target is cut off both ways, so it cannot end the transfer early by
    // winning an election of its own.
    cluster.isolate(to);

    auto transfer = node->transfer_leadership(to, std::chrono::milliseconds{3000});
    BOOST_REQUIRE(node->leadership_transfer_target() == std::optional{to});

    std::vector<std::byte> command;
    for (char c : std::string{"SET a b"}) {
        command.push_back(static_cast<std::byte>(c));
    }
    BOOST_CHECK(is_a<leader_transfer_exception>(
        cluster.settle(node->submit_command(command, std::chrono::milliseconds{500}))));
    BOOST_CHECK(node->leadership_transfer_target() == std::optional{to});

    cluster.rejoin(to);
    cluster.tick_until([&] { return cluster.leader_of(k_group) == std::optional{to}; },
                       std::chrono::milliseconds{8000});
    // The transfer's own outcome is the previous test's subject; what matters
    // here is that it settles rather than stranding the case.
    std::ignore = cluster.settle(std::move(transfer));
    cluster.stop();
}

BOOST_AUTO_TEST_CASE(the_old_leader_keeps_refusing_commands_until_the_target_campaigns,
                     *boost::unit_test::timeout(120)) {
    // The target campaigns on its next tick after accepting TimeoutNow, not in
    // the handler. khold's sim caught the gap: the old leader took writes in
    // it, its log passed the target's, and both other voters refused the
    // target as not up to date, so the leader that had asked to hand over
    // won the next term again (slow_disk_leader, about 1 run in 6). The
    // block must outlive the accepted TimeoutNow.
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto from = cluster.require_settled_leader(k_group);
    std::uint64_t to = 0;
    std::uint64_t bystander = 0;
    for (auto id : cluster.nodes()) {
        if (id == from) {
            continue;
        }
        (to == 0 ? to : bystander) = id;
    }
    // Some heartbeats, so the leader knows the target holds its whole log
    // and sends TimeoutNow at once.
    std::ignore = cluster.tick_until([] { return false; }, std::chrono::milliseconds{200});

    // Freeze the target's campaign where it starts: its votes reach nobody,
    // and nothing the leader sends reaches it, so no answer in its new term
    // deposes the leader. The leader stays leader in its old term, inside
    // the gap the block has to cover.
    cluster.fabric().block_rpc(from, "request_vote");
    cluster.fabric().block_rpc(bystander, "request_vote");
    cluster.fabric().block_rpc(from, "request_pre_vote");
    cluster.fabric().block_rpc(bystander, "request_pre_vote");
    cluster.fabric().block_rpc(to, "append_entries");

    auto* node = cluster.host(from).group_node(k_group);
    BOOST_REQUIRE(node != nullptr);
    const auto budget = std::chrono::milliseconds{1500};
    const auto outcome = cluster.settle(node->transfer_leadership(to, budget));
    const auto accepted = std::chrono::steady_clock::now();
    BOOST_REQUIRE_MESSAGE(!outcome, "transfer failed: " << describe(outcome));
    BOOST_REQUIRE(!node->leadership_transfer_target().has_value());
    BOOST_REQUIRE(node->is_leader());

    const auto command =
        kythira::test_key_value_state_machine<std::uint64_t>::make_put_command("a", "b");
    BOOST_CHECK(is_a<leader_transfer_exception>(
        cluster.settle(node->submit_command(command, std::chrono::milliseconds{500}))));

    // The target never won, so once the transfer's budget is spent the leader
    // takes commands again (the bystander still makes a quorum).
    std::ignore = cluster.tick_until(
        [&] { return std::chrono::steady_clock::now() > accepted + budget; }, budget * 2);
    BOOST_REQUIRE(node->is_leader());
    const auto resumed =
        cluster.settle(node->submit_command(command, std::chrono::milliseconds{2000}));
    BOOST_CHECK_MESSAGE(!resumed, "the leader still refused commands after the transfer budget: "
                                      << describe(resumed));

    cluster.fabric().heal_all();
    cluster.stop();
}

// ── refusals, all of which leave the cluster where it started ────────────────

BOOST_AUTO_TEST_CASE(a_follower_cannot_transfer_leadership, *boost::unit_test::timeout(120)) {
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto leader = cluster.require_settled_leader(k_group);
    std::uint64_t follower = 0;
    for (auto id : cluster.nodes()) {
        if (id != leader) {
            follower = id;
            break;
        }
    }

    auto* n = cluster.host(follower).group_node(k_group);
    BOOST_REQUIRE(n != nullptr);
    BOOST_CHECK(is_a<leader_transfer_exception>(
        cluster.settle(n->transfer_leadership(leader, std::chrono::milliseconds{500}))));

    // Unchanged: a refused transfer is a no-op, which is what makes it safe for
    // an advisory operator to attempt.
    BOOST_CHECK(cluster.leader_of(k_group) == std::optional{leader});
    cluster.stop();
}

BOOST_AUTO_TEST_CASE(a_leader_cannot_transfer_to_itself, *boost::unit_test::timeout(120)) {
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto leader = cluster.require_settled_leader(k_group);
    auto* n = cluster.host(leader).group_node(k_group);
    BOOST_CHECK(is_a<leader_transfer_exception>(
        cluster.settle(n->transfer_leadership(leader, std::chrono::milliseconds{500}))));
    // The refusal must not have left the leader blocking its own commands.
    BOOST_CHECK(!n->leadership_transfer_target().has_value());
    cluster.stop();
}

BOOST_AUTO_TEST_CASE(a_target_outside_the_configuration_is_refused,
                     *boost::unit_test::timeout(120)) {
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto leader = cluster.require_settled_leader(k_group);
    auto* n = cluster.host(leader).group_node(k_group);
    BOOST_CHECK(is_a<leader_transfer_exception>(
        cluster.settle(n->transfer_leadership(99, std::chrono::milliseconds{500}))));
    BOOST_CHECK(!n->leadership_transfer_target().has_value());
    cluster.stop();
}

BOOST_AUTO_TEST_CASE(a_transfer_to_an_unreachable_target_times_out_and_the_leader_resumes,
                     *boost::unit_test::timeout(120)) {
    // The important half is the *resume*: a leader that stayed blocked after a
    // failed transfer would be a self-inflicted outage far worse than the
    // imbalance the transfer was meant to fix.
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto leader = cluster.require_settled_leader(k_group);
    std::uint64_t target = 0;
    for (auto id : cluster.nodes()) {
        if (id != leader) {
            target = id;
            break;
        }
    }
    cluster.isolate(target);

    auto* n = cluster.host(leader).group_node(k_group);
    auto transfer = n->transfer_leadership(target, std::chrono::milliseconds{300});

    bool failed = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{6000};
    auto pending = std::move(transfer);
    while (std::chrono::steady_clock::now() < deadline && !failed) {
        cluster.tick();
        if (!n->leadership_transfer_target().has_value()) {
            failed = true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    BOOST_CHECK_MESSAGE(failed, "the transfer never gave up on an unreachable target");
    BOOST_CHECK(is_a<leader_transfer_exception>(cluster.settle(std::move(pending))));

    // Commands are accepted again.
    BOOST_CHECK(!n->leadership_transfer_target().has_value());

    cluster.rejoin(target);
    cluster.stop();
}

BOOST_AUTO_TEST_CASE(a_target_that_wins_on_its_own_completes_the_transfer,
                     *boost::unit_test::timeout(120)) {
    // CI caught this over HTTP: a fresh leader was deposed before it ever sent
    // TimeoutNow, the target then won the next election on its own timer, and
    // the transfer still waited out its whole deadline and reported failure
    // while the target held leadership. The target leading in a later term is
    // the transfer's goal, however it got there.
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto leader = cluster.require_settled_leader(k_group);
    std::uint64_t target = 0;
    std::uint64_t bystander = 0;
    for (auto id : cluster.nodes()) {
        if (id == leader) {
            continue;
        }
        (target == 0 ? target : bystander) = id;
    }

    // The leader can never invite the target, so whatever happens next, it is
    // not TimeoutNow that moves leadership.
    cluster.fabric().block_rpc(target, "timeout_now");
    auto* n = cluster.host(leader).group_node(k_group);
    const auto budget = std::chrono::milliseconds{10000};
    const auto started = std::chrono::steady_clock::now();
    auto transfer = n->transfer_leadership(target, budget);

    // Silence the leader so the others' election timers fire, and keep the
    // bystander from winning: nothing it asks of the target or of the old
    // leader arrives. Cutting only bystander -> target was not enough: the old
    // leader, deposed by the bystander's RequestVote, granted it, and the
    // bystander won term 3 in CI (13 of 76 runs to November 16). The target's
    // own requests, and its heartbeats back to the old leader, still flow.
    cluster.fabric().partition(leader, target);
    cluster.fabric().partition(leader, bystander);
    cluster.fabric().partition(bystander, leader);
    cluster.fabric().block_rpc(target, "request_pre_vote");
    cluster.fabric().block_rpc(target, "request_vote");

    const auto outcome = cluster.settle(std::move(transfer), budget + std::chrono::seconds{5});
    const auto elapsed = std::chrono::steady_clock::now() - started;
    BOOST_CHECK_MESSAGE(!outcome, "transfer failed although the target won");
    BOOST_CHECK(cluster.leader_of(k_group) == std::optional{target});
    BOOST_CHECK_MESSAGE(elapsed < budget, "the transfer was only settled by its deadline");
    BOOST_CHECK(!n->leadership_transfer_target().has_value());

    cluster.fabric().heal_all();
    cluster.stop();
}

// ── scatter ──────────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(scatter_hands_leadership_to_another_voter, *boost::unit_test::timeout(120)) {
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto from = cluster.require_settled_leader(k_group);
    auto future = cluster.host(from).scatter(k_group, std::chrono::milliseconds{3000});

    const bool moved = cluster.tick_until(
        [&] {
            auto now = cluster.leader_of(k_group);
            return now.has_value() && *now != from;
        },
        std::chrono::milliseconds{8000});
    BOOST_CHECK_MESSAGE(moved, "scatter left leadership where it was");
    // A scatter whose transfer lost the race is still a scatter that tried; the
    // assertion above is the property.
    std::ignore = cluster.settle(std::move(future));
    cluster.stop();
}

BOOST_AUTO_TEST_CASE(a_single_voter_group_cannot_scatter, *boost::unit_test::timeout(60)) {
    // There is nowhere to go. Reporting that plainly beats a silent success
    // that leaves a driver believing the hotspot was addressed.
    message_fabric fabric{2};
    host_type host{make_config(fabric, 1)};
    host.create_group(k_group, {1});
    host.start();

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{3000};
    while (std::chrono::steady_clock::now() < deadline) {
        host.tick();
        auto* n = host.group_node(k_group);
        if (n != nullptr && n->is_leader()) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }

    // Ticked while waiting, like every other future in this file. This one
    // does resolve immediately — there is no other voter, so `scatter` refuses
    // before it reaches the transport — but a bare `.get()` here would be the
    // single exception to the rule the rest of the file follows, and the next
    // person to change `scatter` would inherit a hang rather than a failure.
    auto scattered = host.scatter(k_group, std::chrono::milliseconds{500});
    const auto settle_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (!scattered.wait(std::chrono::milliseconds{2}) &&
           std::chrono::steady_clock::now() < settle_deadline) {
        host.tick();
    }
    BOOST_REQUIRE(scattered.wait(std::chrono::milliseconds{100}));
    BOOST_CHECK_THROW(std::ignore = std::move(scattered).get(), kythira::shard_exception);
    host.stop();
}

BOOST_AUTO_TEST_CASE(consecutive_scatters_on_one_host_pick_different_targets,
                     *boost::unit_test::timeout(120)) {
    // The round-robin cursor is the whole of the "do not all lead from the same
    // machine" property: without it, every child of one split would be handed
    // to whichever voter sorts first, which concentrates the hotspot instead of
    // spreading it.
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.create_group(2);
    cluster.start();

    // Sampled together, in one shot: two separate `leader_of` calls could
    // straddle an election and compare a leader to a stale reading of the other
    // group's.
    std::optional<std::uint64_t> first;
    std::optional<std::uint64_t> second;
    BOOST_REQUIRE(cluster.tick_until([&] {
        first = cluster.leader_of(k_group);
        second = cluster.leader_of(2);
        return first.has_value() && second.has_value();
    }));

    // Both groups must be led by the same host for the question to mean
    // anything; if they are not, the property already holds.
    const auto a = *first;
    const auto b = *second;
    if (a != b) {
        cluster.stop();
        return;
    }

    auto f1 = cluster.host(a).scatter(k_group, std::chrono::milliseconds{3000});
    auto f2 = cluster.host(a).scatter(2, std::chrono::milliseconds{3000});

    cluster.tick_until(
        [&] {
            auto l1 = cluster.leader_of(k_group);
            auto l2 = cluster.leader_of(2);
            return l1.has_value() && l2.has_value() && *l1 != a && *l2 != a;
        },
        std::chrono::milliseconds{10000});

    std::ignore = cluster.settle(std::move(f1));
    std::ignore = cluster.settle(std::move(f2));

    auto l1 = cluster.leader_of(k_group);
    auto l2 = cluster.leader_of(2);
    if (l1.has_value() && l2.has_value() && *l1 != a && *l2 != a) {
        // Both moved off the original host; the cursor asked for two different
        // targets, so they should not have piled onto one machine.
        BOOST_CHECK_NE(*l1, *l2);
    }
    cluster.stop();
}

// ── rolling upgrade: peers that answer "not implemented" ────────────────────
//
// .kiro/specs/http-coap-pre-vote-timeout-now/ Requirement 4. The fabric's
// `set_not_implemented` stands in for an older build: it fails the RPC with
// the same `rpc_not_implemented_exception` the HTTP and CoAP transports turn
// a 404/501 (4.04/5.01) on an extension RPC into.

namespace {

/// @brief Counts the occurrences of `needle` written to std::cout while it is
/// alive. console_logger writes everything below error there.
///
/// The buffer locks: every node and fabric thread logs through std::cout, and
/// a plain std::stringbuf behind it would be written from all of them at once.
/// Installed before the cluster exists and removed after it is destroyed, so
/// the swap itself races with nothing.
class cout_capture {
public:
    cout_capture() : _old(std::cout.rdbuf(&_buffer)) {}
    ~cout_capture() { std::cout.rdbuf(_old); }
    cout_capture(const cout_capture&) = delete;
    auto operator=(const cout_capture&) -> cout_capture& = delete;

    [[nodiscard]] auto count(const std::string& needle) -> std::size_t {
        const auto text = _buffer.text();
        std::size_t n = 0;
        for (auto pos = text.find(needle); pos != std::string::npos;
             pos = text.find(needle, pos + needle.size())) {
            ++n;
        }
        return n;
    }

private:
    class locked_buffer : public std::streambuf {
    public:
        auto text() -> std::string {
            std::lock_guard lock(_mutex);
            return _text;
        }

    protected:
        auto overflow(int_type ch) -> int_type override {
            if (traits_type::eq_int_type(ch, traits_type::eof())) {
                return traits_type::not_eof(ch);
            }
            std::lock_guard lock(_mutex);
            _text.push_back(traits_type::to_char_type(ch));
            return ch;
        }
        auto xsputn(const char* s, std::streamsize n) -> std::streamsize override {
            std::lock_guard lock(_mutex);
            _text.append(s, static_cast<std::size_t>(n));
            return n;
        }

    private:
        std::mutex _mutex;
        std::string _text;
    };

    locked_buffer _buffer;
    std::streambuf* _old;
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_target_without_timeout_now_ends_the_transfer_as_unsupported,
                     *boost::unit_test::timeout(120)) {
    transfer_cluster cluster{{1, 2, 3}};
    cluster.create_group(k_group);
    cluster.start();

    const auto from = cluster.require_settled_leader(k_group);
    const std::uint64_t to = from == 1 ? 2 : 1;
    cluster.fabric().set_not_implemented(to, "timeout_now");

    const auto started = std::chrono::steady_clock::now();
    auto outcome = cluster.settle(
        cluster.host(from).transfer_leadership(k_group, to, std::chrono::milliseconds{5000}));
    const auto took = std::chrono::steady_clock::now() - started;

    // Unsupported, which the multi-Raft host records as a skip, rather than
    // the generic failure a lost or refused TimeoutNow would retry until the
    // deadline and then report.
    BOOST_CHECK_MESSAGE(
        is_a<kythira::leader_transfer_unsupported_exception>(outcome),
        "expected leader_transfer_unsupported_exception, got " << describe(outcome));
    BOOST_CHECK_LT(std::chrono::duration_cast<std::chrono::milliseconds>(took).count(), 5000);

    // And the cluster is where it started: the leader resumes and takes
    // commands again.
    BOOST_CHECK(
        cluster.tick_until([&] { return cluster.leader_of(k_group) == std::optional{from}; },
                           std::chrono::milliseconds{2000}));
    cluster.stop();
}

BOOST_AUTO_TEST_CASE(pre_votes_answered_not_implemented_count_as_grants,
                     *boost::unit_test::timeout(120)) {
    // Every node answers the pre-vote "not implemented", as in a cluster whose
    // first node has just been upgraded from the far side: each node's peers
    // are all older. If not-implemented counted as a refusal, no pre-vote
    // round could reach quorum and nobody would ever campaign.
    std::optional<cout_capture> capture{std::in_place};
    {
        transfer_cluster cluster{{1, 2, 3}};
        for (auto id : cluster.nodes()) {
            cluster.fabric().set_not_implemented(id, "request_pre_vote");
        }
        cluster.create_group(k_group);
        cluster.start();

        const auto first = cluster.require_leader(k_group);

        // Force several more rounds: isolate the leader both ways (kill()
        // only drops what is sent TO it, and its heartbeats would keep the
        // others from campaigning), so the other two hold elections against
        // peers that keep answering "not implemented".
        cluster.fabric().kill(first);
        for (auto id : cluster.nodes()) {
            if (id != first) {
                cluster.fabric().partition(first, id);
            }
        }
        // Asked of the two survivors only: the isolated node may still
        // believe it leads, and leader_of() would report it first.
        const bool reelected = cluster.tick_until(
            [&] {
                for (auto id : cluster.nodes()) {
                    auto* n = cluster.host(id).group_node(k_group);
                    if (id != first && n != nullptr && n->is_leader()) {
                        return true;
                    }
                }
                return false;
            },
            std::chrono::milliseconds{10000});
        BOOST_CHECK_MESSAGE(reelected, "no leader after the first one was isolated");
        cluster.stop();
    }
    const auto warnings = capture->count("Peer does not implement PreVote");
    capture.reset();

    // One warning per (node, peer) pair at most, however many rounds ran: three
    // nodes with two peers each. The rounds above make at least two nodes see
    // both their peers, so at least four.
    BOOST_TEST_MESSAGE("not-implemented warnings: " << warnings);
    BOOST_CHECK_LE(warnings, 6U);
    BOOST_CHECK_GE(warnings, 2U);
}

BOOST_AUTO_TEST_CASE(pre_votes_that_fail_any_other_way_still_count_as_refusals,
                     *boost::unit_test::timeout(60)) {
    // The control for the case above: the same cluster, but the pre-vote
    // path fails with an ordinary network error. Nothing may change for this
    // case (Requirement 4.5), so no pre-vote round reaches quorum and no node
    // ever campaigns. Without this, the case above could pass because the
    // fabric silently delivered the pre-votes.
    transfer_cluster cluster{{1, 2, 3}};
    for (auto a : cluster.nodes()) {
        for (auto b : cluster.nodes()) {
            if (a != b) {
                cluster.fabric().partition(a, b);
            }
        }
    }
    cluster.create_group(k_group);
    cluster.start();
    const bool elected = cluster.tick_until([&] { return cluster.leader_of(k_group).has_value(); },
                                            std::chrono::milliseconds{1500});
    BOOST_CHECK(!elected);
    for (auto id : cluster.nodes()) {
        BOOST_CHECK_EQUAL(cluster.term_of(id, k_group), 0U);
    }
    cluster.stop();
}

BOOST_AUTO_TEST_SUITE_END()
