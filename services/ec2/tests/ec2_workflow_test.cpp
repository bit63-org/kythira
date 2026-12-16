// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Workflows and the launch workflow (`.kiro/specs/ec2-compatible-api/`
// task 7; Requirements 7.1, 7.2, 7a and 16.4):
//
// - the workflow record: one result per step, compensation in reverse,
//   snapshots;
// - launches end to end on simulated helms: reservations before commands,
//   NIC functions from the reservation, the footprint fed from
//   reservations;
// - a failed command at each step compensates in reverse and leaves
//   nothing behind;
// - a seeded property test: lost proposals (before and after commit) in
//   both the workflow group and the server group, leader changes in both,
//   link cuts and refused commands at random steps; every workflow
//   finishes or compensates, a succeeded launch has its VM and NICs and
//   reservation, a failed one has none of them, no step ever committed two
//   results, and the footprint matches the reservations.

#define BOOST_TEST_MODULE ec2_workflow_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_launch.hpp>
#include <kythira/ec2/ec2_placement.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_sim_fleet.hpp>
#include <kythira/ec2/ec2_workflows.hpp>

#include "ec2_fleet_test_support.hpp"
#include "ec2_signing_test_support.hpp"
#include "helm/mailbox.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace mb = ak::helm::mailbox;
using namespace kythira::ec2::test::fleet;

namespace {

/// Any of the module's state machines behind a replicated log with lost
/// answers and leader changes (snapshot plus tail).
template<typename SM> struct cluster {
    std::vector<std::vector<std::byte>> log;
    std::vector<std::byte> snapshot;
    std::uint64_t snapshot_index = 0;
    SM leader;
    std::size_t lose_before_commit = 0;
    std::size_t lose_after_commit = 0;

    auto propose(std::vector<std::byte> cmd) -> std::optional<std::vector<std::byte>> {
        if (lose_before_commit > 0) {
            --lose_before_commit;
            return std::nullopt;
        }
        log.push_back(std::move(cmd));
        auto r = leader.apply(log.back(), log.size());
        if (lose_after_commit > 0) {
            --lose_after_commit;
            return std::nullopt;
        }
        return r;
    }
    void take_snapshot() {
        snapshot = leader.get_state();
        snapshot_index = log.size();
    }
    void change_leader() {
        SM fresh;
        if (!snapshot.empty()) {
            fresh.restore_from_snapshot(snapshot, snapshot_index);
        }
        for (auto i = snapshot_index; i < log.size(); ++i) {
            (void)fresh.apply(log[i], i + 1);
        }
        BOOST_REQUIRE(fresh.get_state() == leader.get_state());
        leader = std::move(fresh);
    }
};

constexpr std::uint8_t nic_slot = 3;
const std::string account = "111122223333";

auto local_key() -> ec2::signing_key {
    return {._key_id = key1,
            ._public = ec2::test::fixed<32>(ec2::test::rfc_test1_public),
            ._backend = ec2::key_backend::local,
            ._ref = "k1",
            ._state = ec2::key_state::signing};
}

/// A small fleet: server groups (one in-process group holds them all),
/// simulated helms, the workflow group and the footprint group.
struct world {
    group_cluster servers;
    cluster<ec2::workflow_state_machine> workflows;
    cluster<ec2::footprint_state_machine> footprints;
    ec2::local_signer signer;
    std::unique_ptr<ec2::server_group_backend> backend;
    std::map<std::uint64_t, std::unique_ptr<ec2::sim_helm>> helms;
    std::unique_ptr<ec2::workflow_worker> worker;
    std::int64_t now = 0;

    explicit world(const std::vector<std::uint64_t>& ids, std::uint16_t cores = 64,
                   std::uint64_t seed = 1) {
        BOOST_REQUIRE(signer.add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
        for (const auto id : ids) {
            auto reg = register_cmd(id);
            reg._domain = {._cell = static_cast<std::uint32_t>(id % 2),
                           ._spine = static_cast<std::uint32_t>(10 + (id % 4)),
                           ._rack = static_cast<std::uint32_t>(100 + id)};
            reg._nic_slot = nic_slot;
            reg._nic_functions = 4;
            servers.run(reg);
        }
        backend = servers.backend();
        for (const auto id : ids) {
            helms[id] = std::make_unique<ec2::sim_helm>(id, controller_keys(), seed);
            helms[id]->hull()._cores_total = cores;
            helms[id]->connect(*backend, now);
        }
        ec2::launch_context ctx;
        ctx._propose = [this](std::uint64_t s, std::vector<std::byte> c) {
            return servers.propose(s, std::move(c));
        };
        ctx._read = [this](std::uint64_t s) -> std::optional<ec2::server_record> {
            const auto* r = servers.leader.server(s);
            return r == nullptr ? std::nullopt : std::optional{*r};
        };
        ctx._footprint = [this](const std::string&, std::vector<std::byte> c) {
            return footprints.propose(std::move(c));
        };
        ctx._signing_key = [] { return std::optional{local_key()}; };
        ctx._signer = &signer;
        worker = std::make_unique<ec2::workflow_worker>(
            [this](std::vector<std::byte> c) { return workflows.propose(std::move(c)); },
            [this] { return &workflows.leader; });
        worker->define(std::string(ec2::k_launch_kind),
                       std::make_shared<ec2::launch_definition>(std::move(ctx)));
    }

    auto candidates() -> std::vector<ec2::placement_candidate> {
        std::vector<ec2::placement_candidate> out;
        for (const auto& [id, rec] : servers.leader.servers()) {
            out.push_back(ec2::capacity_of(rec));
        }
        return out;
    }

    auto launch(std::uint32_t min, std::uint32_t max, std::uint64_t first_vm,
                std::uint32_t vcpus = 2, std::size_t nics = 1) -> ec2::launch_result {
        ec2::launch_request req{
            ._account = account, ._min_count = min, ._max_count = max, ._vcpus = vcpus};
        for (std::uint32_t i = 0; i < max; ++i) {
            ec2::launch_request::instance inst{._vm_id = first_vm + i};
            for (std::size_t k = 0; k < nics; ++k) {
                inst._nics.push_back(
                    {._vni = 100,
                     ._nic_id = ((first_vm + i) << 4U) + k,
                     ._mac = {std::byte{0x02}, std::byte{1}, std::byte{2}, std::byte{3},
                              std::byte{4}, std::byte{static_cast<unsigned char>(i)}}});
            }
            req._instances.push_back(std::move(inst));
        }
        return ec2::start_launch(
            req, candidates(), footprints.leader.of(account), ec2::spread_level::cell,
            [this](std::vector<std::byte> c) { return workflows.propose(std::move(c)); });
    }

    /// Worker passes and helm pumps until nothing moves.
    auto settle(int rounds = 40) -> void {
        for (int i = 0; i < rounds; ++i) {
            now += 10;
            const auto moved = worker->run(4);
            for (auto& [id, h] : helms) {
                h->pump(now);
            }
            if (moved == 0 && i > 3) {
                // One more pump round lets outcomes land before the next pass.
                bool open = false;
                for (const auto& [id, wf] : workflows.leader.workflows()) {
                    open = open || !wf.finished();
                }
                if (!open) {
                    return;
                }
            }
        }
    }

    auto wf(const std::string& id) -> const ec2::workflow_record& {
        const auto* w = workflows.leader.workflow(id);
        BOOST_REQUIRE(w != nullptr);
        return *w;
    }
};

auto reserved_footprint(const world& w) -> ec2::footprint {
    ec2::footprint f;
    for (const auto& [id, rec] : w.servers.leader.servers()) {
        for (std::size_t n = 0; n < rec._reservations.size(); ++n) {
            f.add(ec2::normalize(rec._domain, id));
        }
    }
    return f;
}

}  // namespace

// ---- the workflow record ----------------------------------------------------------

BOOST_AUTO_TEST_CASE(steps_commit_one_result_and_compensate_in_reverse) {
    cluster<ec2::workflow_state_machine> g;
    using st = ec2::workflow_status;
    const auto run = [&g](const ec2::workflow_command& c) {
        return ec2::workflow_state_machine::decode_result(*g.propose(ec2::encode_command(c)));
    };
    const std::vector<std::byte> r1{std::byte{1}};
    const std::vector<std::byte> r2{std::byte{2}};
    BOOST_TEST((run(ec2::start_workflow_command{"w", "k", {}, {}}) == st::invalid));
    BOOST_TEST((run(ec2::start_workflow_command{"w", "k", {}, {"a", "b", "c"}}) == st::ok));
    BOOST_TEST((run(ec2::start_workflow_command{"w", "k", {}, {"a", "b", "c"}}) == st::ok));
    BOOST_TEST((run(ec2::start_workflow_command{"w", "other", {}, {"a"}}) == st::exists));
    BOOST_TEST((run(ec2::complete_step_command{"w", 1, r1}) == st::stale));
    BOOST_TEST((run(ec2::complete_step_command{"w", 0, r1}) == st::ok));
    BOOST_TEST((run(ec2::complete_step_command{"w", 0, r1}) == st::ok));        // a replay
    BOOST_TEST((run(ec2::complete_step_command{"w", 0, r2}) == st::conflict));  // 16.4
    BOOST_TEST((run(ec2::complete_step_command{"w", 1, r2}) == st::ok));
    BOOST_TEST((run(ec2::fail_step_command{"w", 1, "x"}) == st::stale));
    BOOST_TEST((run(ec2::fail_step_command{"w", 2, "Server.InternalError"}) == st::ok));
    BOOST_TEST((run(ec2::fail_step_command{"w", 2, "again"}) == st::ok));  // the first stands
    BOOST_TEST((run(ec2::complete_step_command{"w", 2, r1}) == st::stale));
    const auto* wf = g.leader.workflow("w");
    BOOST_TEST((wf->_phase == ec2::workflow_phase::compensating));
    BOOST_TEST(wf->_reason == "Server.InternalError");
    BOOST_TEST(wf->_undo == 3U);  // the failed step too
    BOOST_TEST((run(ec2::compensated_step_command{"w", 0}) == st::stale));
    BOOST_TEST((run(ec2::compensated_step_command{"w", 2}) == st::ok));
    BOOST_TEST((run(ec2::compensated_step_command{"w", 2}) == st::ok));
    g.take_snapshot();
    BOOST_TEST((run(ec2::compensated_step_command{"w", 1}) == st::ok));
    g.change_leader();
    BOOST_TEST((run(ec2::compensated_step_command{"w", 0}) == st::ok));
    BOOST_TEST((g.leader.workflow("w")->_phase == ec2::workflow_phase::failed));
    BOOST_TEST((run(ec2::complete_step_command{"nope", 0, r1}) == st::unknown));
    BOOST_TEST((ec2::workflow_state_machine::decode_result(
                    *g.propose({std::byte{1}, std::byte{9}})) == st::invalid));
}

// ---- launches ---------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(a_launch_reserves_creates_and_attaches) {
    world w({11, 12, 13, 14});
    const auto r = w.launch(2, 4, 0x1000, 2, 2);
    BOOST_REQUIRE(!r._insufficient);
    BOOST_REQUIRE(r._workflows.size() == 4U);
    w.settle();
    std::set<std::uint64_t> servers;
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& wf = w.wf(r._workflows[i]);
        BOOST_TEST((wf._phase == ec2::workflow_phase::succeeded), wf._id << " " << wf._reason);
        const auto params = ec2::decode_launch_params(wf._params);
        servers.insert(params._server);
        auto& hull = w.helms[params._server]->hull();
        BOOST_TEST(hull._vms.contains(params._vm_id));
        // Two NICs on the reservation's functions of the NIC slot.
        const auto& res = w.servers.leader.server(params._server)->_reservations.at(wf._id);
        BOOST_REQUIRE(res._nic_functions.size() == 2U);
        for (const auto f : res._nic_functions) {
            const auto it = hull._devices.find((std::uint32_t{nic_slot} << 16U) | f);
            BOOST_REQUIRE(it != hull._devices.end());
            BOOST_TEST(it->second == params._vm_id);
        }
    }
    BOOST_TEST(servers.size() == 4U);  // spread: one per server
    BOOST_TEST((w.footprints.leader.of(account) == reserved_footprint(w)));
}

BOOST_AUTO_TEST_CASE(min_count_fails_the_call_before_anything_starts) {
    world w({11}, 8);
    const auto r = w.launch(5, 5, 0x2000, 2, 1);  // 8 cores, 2 each: 4 fit
    BOOST_TEST(r._insufficient);
    BOOST_TEST(r._workflows.empty());
    BOOST_TEST(w.workflows.leader.workflows().empty());
    const auto some = w.launch(1, 5, 0x2000, 2, 1);
    BOOST_TEST(some._workflows.size() == 4U);
}

BOOST_AUTO_TEST_CASE(a_refused_command_compensates_in_reverse_at_each_step) {
    // create_vm refused (capacity), attach_nic/0 refused, attach_nic/1
    // refused: each leaves nothing behind.
    const std::vector<std::pair<mb::Type, int>> faults{
        {mb::Type::create_vm, 0}, {mb::Type::attach_device, 0}, {mb::Type::attach_device, 1}};
    for (const auto& [type, skip] : faults) {
        world w({11});
        auto& helm = *w.helms[11];
        const auto r = w.launch(1, 1, 0x3000, 2, 2);
        BOOST_REQUIRE(r._workflows.size() == 1U);
        helm.fail_next(type,
                       type == mb::Type::create_vm ? p::CommandStatus::insufficient_resources
                                                   : p::CommandStatus::conflict,
                       static_cast<std::uint32_t>(skip));
        w.settle();
        const auto& wf = w.wf(r._workflows[0]);
        BOOST_TEST((wf._phase == ec2::workflow_phase::failed));
        BOOST_TEST(wf._reason == (type == mb::Type::create_vm
                                      ? "Server.InsufficientInstanceCapacity"
                                      : "Server.InternalError"));
        BOOST_TEST(helm.hull()._vms.empty());
        BOOST_TEST(helm.hull()._devices.empty());
        BOOST_TEST(w.servers.leader.server(11)->_reservations.empty());
        BOOST_TEST((w.footprints.leader.of(account) == ec2::footprint{}));
    }
}

BOOST_AUTO_TEST_CASE(a_full_server_fails_the_reservation) {
    world w({11}, 4);
    const auto r = w.launch(1, 1, 0x4000, 2, 1);
    BOOST_REQUIRE(r._workflows.size() == 1U);
    // Someone else's reservation took the room after placement read it.
    w.servers.run(ec2::reserve_command{11, "other", "acct2", 77, 4, 0, 0});
    w.settle();
    const auto& wf = w.wf(r._workflows[0]);
    BOOST_TEST((wf._phase == ec2::workflow_phase::failed));
    BOOST_TEST(wf._reason == "Server.InsufficientInstanceCapacity");
    BOOST_TEST(w.helms[11]->hull()._vms.empty());
    BOOST_TEST(w.servers.leader.server(11)->_reservations.size() == 1U);  // only "other"
}

// ---- property ----------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(every_launch_finishes_or_compensates_under_faults) {
    const std::vector<mb::Type> types{mb::Type::create_vm, mb::Type::attach_device,
                                      mb::Type::destroy_vm, mb::Type::detach_device};
    std::size_t succeeded = 0;
    std::size_t failed = 0;
    for (int seed = 1; seed <= 30; ++seed) {
        std::mt19937_64 rng(static_cast<std::uint64_t>(seed));
        world w({11, 12, 13}, 64, static_cast<std::uint64_t>(seed));
        std::vector<std::string> ids;
        std::uint64_t vm = 0x10000;
        std::size_t conflicts = 0;
        for (int step = 0; step < 150; ++step) {
            w.now += 10;
            switch (rng() % 10) {
                case 0: {
                    const auto r = w.launch(1, 1 + (rng() % 3), vm, 2, rng() % 3);
                    vm += 3;
                    ids.insert(ids.end(), r._workflows.begin(), r._workflows.end());
                    break;
                }
                case 1:
                    w.servers.lose_before_commit = 1;
                    break;
                case 2:
                    w.servers.lose_after_commit = 1;
                    break;
                case 3:
                    if (rng() % 2 == 0) {
                        w.workflows.lose_before_commit = 1;
                    } else {
                        w.workflows.lose_after_commit = 1;
                    }
                    break;
                case 4:
                    if (rng() % 3 == 0) {
                        w.servers.take_snapshot();
                        w.workflows.take_snapshot();
                    }
                    w.servers.change_leader();
                    w.workflows.change_leader();
                    break;
                case 5: {
                    auto& h = *w.helms[11 + (rng() % 3)];
                    h.partition(w.now);
                    h.heal(*w.backend, w.now);
                    break;
                }
                case 6:
                    w.helms[11 + (rng() % 3)]->fail_next(types[rng() % types.size()],
                                                         p::CommandStatus::internal_error);
                    break;
                default:
                    w.worker->run(2);
                    for (auto& [id, h] : w.helms) {
                        h->pump(w.now);
                    }
                    break;
            }
        }
        // Heal and drain.
        w.servers.lose_before_commit = w.servers.lose_after_commit = 0;
        w.workflows.lose_before_commit = w.workflows.lose_after_commit = 0;
        for (auto& [id, h] : w.helms) {
            h->heal(*w.backend, w.now);
        }
        w.settle(200);
        for (const auto& [id, wf] : w.workflows.leader.workflows()) {
            BOOST_TEST(wf.finished(),
                       "seed " << seed << " " << id << " stuck at " << wf._next << "/" << wf._undo);
            const auto params = ec2::decode_launch_params(wf._params);
            const auto& hull = w.helms[params._server]->hull();
            const auto* rec = w.servers.leader.server(params._server);
            std::size_t devices = 0;
            for (const auto& [k, owner] : hull._devices) {
                devices += owner == params._vm_id ? 1 : 0;
            }
            succeeded += wf._phase == ec2::workflow_phase::succeeded ? 1 : 0;
            failed += wf._phase == ec2::workflow_phase::failed ? 1 : 0;
            if (wf._phase == ec2::workflow_phase::succeeded) {
                BOOST_TEST(hull._vms.contains(params._vm_id), "seed " << seed << " " << id);
                BOOST_TEST(devices == params._nics.size(), "seed " << seed << " " << id);
                BOOST_TEST(rec->_reservations.contains(id), "seed " << seed << " " << id);
            } else if (wf._phase == ec2::workflow_phase::failed) {
                BOOST_TEST(!hull._vms.contains(params._vm_id), "seed " << seed << " " << id);
                BOOST_TEST(devices == 0U, "seed " << seed << " " << id);
                BOOST_TEST(!rec->_reservations.contains(id), "seed " << seed << " " << id);
            }
        }
        // No step ever got a second, different result.
        cluster<ec2::workflow_state_machine> replay;
        for (const auto& entry : w.workflows.log) {
            const auto r = ec2::workflow_state_machine::decode_result(*replay.propose(entry));
            conflicts += r == ec2::workflow_status::conflict ? 1 : 0;
        }
        BOOST_TEST(conflicts == 0U, "seed " << seed);
        BOOST_TEST((w.footprints.leader.of(account) == reserved_footprint(w)), "seed " << seed);
        BOOST_TEST(!ids.empty());
    }
    // The faults bit: both ends were reached many times.
    BOOST_TEST_MESSAGE("launches succeeded " << succeeded << ", compensated " << failed);
    BOOST_TEST(succeeded > 100U);
    BOOST_TEST(failed > 20U);
}
