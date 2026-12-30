// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Stand-in heartbeats to a follower that has a batch in flight.
//
// While an AppendEntries carrying entries is outstanding to a follower, a
// further send to it goes as a heartbeat with no entries (a "stand-in")
// rather than a second copy of the range. Every client command and every
// host tick replicates, and nothing counts the follower as covered while
// its batch is out, so each of those used to send a stand-in, each retried
// on failure. Against a follower that answered slowly or not at all, the
// stand-ins piled up: in the khold docker colocated test a leader held a
// restarted peer's whole connection cap (100) with them for two minutes,
// the peer reset every later connection, the batch's retries included, and
// nothing committed, so the test stuck on "repairing".
//
// The leader here is node 1 of {1, 2, 3}; node 2 answers at once and node 3
// either never answers or refuses every request. The test plays the host:
// a command and a replication round every 2 ms.
#define BOOST_TEST_MODULE raft_standin_heartbeat_test
#include <boost/test/unit_test.hpp>
#include <raft/future_default.hpp>

#include <raft/persistence.hpp>
#include <raft/raft.hpp>
#include <raft/test_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>

#endif
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("raft_standin_heartbeat_test"), nullptr};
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
constexpr std::uint64_t k_quiet = 3;
constexpr auto k_heartbeat = std::chrono::milliseconds{50};
constexpr auto k_tick = std::chrono::milliseconds{2};
constexpr auto k_run = std::chrono::milliseconds{1000};

enum class quiet_mode {
    never_answers,
    refuses
};

/// What the leader sent to node 3, and the answers it is still owed.
struct peer_log {
    std::mutex mu;
    quiet_mode mode{quiet_mode::never_answers};
    std::size_t batches{0};
    std::size_t standins{0};
    std::vector<kythira::promise_default<ae_response_t>> owed;
};

/// Node 2 grants every vote and takes every AppendEntries; node 3 does as
/// `peer_log::mode` says.
class two_peer_client {
public:
    explicit two_peer_client(std::shared_ptr<peer_log> log) : _log(std::move(log)) {}

    template<typename Request>
    auto send_request_vote(std::uint64_t, const Request& request, std::chrono::milliseconds)
        -> kythira::future_default<rv_response_t> {
        return kythira::future_factory_default::makeFuture(
            rv_response_t{._term = request.term(), ._vote_granted = true});
    }
    template<typename Request>
    auto send_append_entries(std::uint64_t target, const Request& request,
                             std::chrono::milliseconds) -> kythira::future_default<ae_response_t> {
        if (target != k_quiet) {
            return kythira::future_factory_default::makeFuture(
                ae_response_t{._term = request.term(),
                              ._success = true,
                              ._conflict_index = std::nullopt,
                              ._conflict_term = std::nullopt});
        }
        const std::lock_guard lock(_log->mu);
        if (request.entries().empty()) {
            ++_log->standins;
        } else {
            ++_log->batches;
        }
        if (_log->mode == quiet_mode::refuses) {
            return kythira::future_factory_default::makeExceptionalFuture<ae_response_t>(
                std::make_exception_ptr(std::runtime_error("connection reset by peer")));
        }
        auto& promise = _log->owed.emplace_back();
        return promise.getFuture();
    }
    template<typename Request>
    auto send_install_snapshot(std::uint64_t, const Request&, std::chrono::milliseconds)
        -> kythira::future_default<kythira::install_snapshot_response<>> {
        return kythira::future_factory_default::makeExceptionalFuture<
            kythira::install_snapshot_response<>>(
            std::make_exception_ptr(std::runtime_error("two_peer_client: no snapshots")));
    }

private:
    std::shared_ptr<peer_log> _log;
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

    using network_client_type = two_peer_client;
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

/// Node 1 of {1, 2, 3}, restarted at term 1 from a snapshot through 10.
auto make_node(const std::shared_ptr<peer_log>& log) -> std::unique_ptr<node_t> {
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
    cfg._election_timeout_min = std::chrono::milliseconds{1000};
    cfg._election_timeout_max = std::chrono::milliseconds{2000};
    cfg._heartbeat_interval = k_heartbeat;
    cfg._rpc_timeout = std::chrono::milliseconds{200};
    return std::make_unique<node_t>(kythira::node_config<test_types>{
        .node_id = 1,
        .network_client = two_peer_client{log},
        .network_server = null_server{},
        .persistence = std::move(engine),
        .logger = kythira::console_logger{kythira::log_level::error},
        .metrics = test_types::metrics_type{},
        .membership = test_types::membership_manager_type{},
        .config = cfg,
        .self_address = "1",
        .peer_discovery = empty_peer_discovery<std::uint64_t, std::string>{}});
}

auto elect(node_t& node) -> void {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (!node.is_leader() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
        node.check_election_timeout();
    }
    BOOST_REQUIRE(node.is_leader());
}

/// A command and a replication round every tick, as a busy host drives a
/// leader, for `k_run`.
auto drive(node_t& node) -> void {
    const auto end = std::chrono::steady_clock::now() + k_run;
    std::uint64_t n = 0;
    while (std::chrono::steady_clock::now() < end) {
        (void)node.submit_command(sm_t::make_put_command("k", std::to_string(++n)),
                                  std::chrono::seconds{30});
        node.replicate_to_followers_if_due();
        std::this_thread::sleep_for(k_tick);
    }
}

}  // namespace

BOOST_AUTO_TEST_SUITE(raft_standin_heartbeat)

// A follower that never answers holds the batch and one stand-in, however
// many commands and ticks pass: the next stand-in waits for that one.
BOOST_AUTO_TEST_CASE(a_follower_that_never_answers_holds_one_standin,
                     *boost::unit_test::timeout(60)) {
    auto log = std::make_shared<peer_log>();
    auto node = make_node(log);
    node->start();
    elect(*node);
    drive(*node);

    std::size_t batches = 0;
    std::size_t standins = 0;
    {
        const std::lock_guard lock(log->mu);
        batches = log->batches;
        standins = log->standins;
    }
    BOOST_TEST_MESSAGE("never answers: batches " << batches << ", stand-ins " << standins);
    // The first send after the election may be an empty probe; then the
    // batch, which never comes back.
    BOOST_TEST(batches <= 2U);
    BOOST_TEST(standins <= 2U);
    node->stop();
}

// A follower that refuses every request at once is sent stand-ins at most
// twice a heartbeat interval while the batch retries, not one a tick, each
// retried.
BOOST_AUTO_TEST_CASE(a_follower_that_refuses_is_sent_standins_at_heartbeat_pace,
                     *boost::unit_test::timeout(60)) {
    auto log = std::make_shared<peer_log>();
    log->mode = quiet_mode::refuses;
    auto node = make_node(log);
    node->start();
    elect(*node);
    drive(*node);

    std::size_t batches = 0;
    std::size_t standins = 0;
    {
        const std::lock_guard lock(log->mu);
        batches = log->batches;
        standins = log->standins;
    }
    BOOST_TEST_MESSAGE("refuses: batches " << batches << ", stand-ins " << standins);
    // Two per heartbeat interval over the run, plus the probes that follow
    // each failed batch (an empty request while no batch is out is not a
    // stand-in, and the counter cannot tell them apart).
    const auto pace = static_cast<std::size_t>(2 * (k_run / k_heartbeat));
    BOOST_TEST(standins <= pace + batches + 2);
    BOOST_TEST(batches >= 1U);
    node->stop();
}

BOOST_AUTO_TEST_SUITE_END()
