// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 7 (.kiro/specs/khold-block-service/ Requirements 2.4-2.6, 5.2,
// 6.4, 7.1, 7.2 and 8.3): a stripe group under real Raft nodes. Two data
// replicas and a witness over the network simulator, each node's engine an
// append sink into its member's StripeGroup:
//
//   - writes land in both data replicas' block stores and every log, the
//     witness's included, holds descriptors only;
//   - a layout committed through the log is applied on every member,
//     witness included;
//   - with a data follower cut off, writes commit once it is recorded
//     lagging, and it converges when it returns;
//   - the leader dies with writes in flight; the other data replica leads,
//     reconciles the union of suspect and unapplied ranges with its own
//     bytes before serving them, and the old leader, restarted after a power
//     loss, converges on the same bytes.

#define BOOST_TEST_MODULE khold_stripe_group_raft_test

#include <boost/test/unit_test.hpp>

#include "khold_raft_group.hpp"
#include "khold_test_layout.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("khold_stripe_group_raft_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

using namespace khold_raft_group;

namespace {

constexpr std::chrono::milliseconds settle_time{600};
constexpr std::uint64_t data_seed = 7;

auto write(std::uint64_t lba, std::uint32_t blocks, std::uint64_t seed) -> kh::GroupCommand {
    std::mt19937_64 rng{seed};
    kh::GroupCommand c;
    c.kind = kh::CommandKind::write;
    c.lba = lba;
    c.blocks = blocks;
    c.epoch = 1;
    c.payload.resize(static_cast<std::size_t>(blocks) * block_size);
    for (auto& b : c.payload) {
        b = static_cast<std::byte>(rng());
    }
    for (std::uint32_t i = 0; i < blocks; ++i) {
        c.crcs.push_back(ak::crc32c::of(
            std::span{c.payload}.subspan(static_cast<std::size_t>(i) * block_size, block_size)));
    }
    return c;
}

auto other_data(std::uint64_t id) -> std::uint64_t {
    return id == 1 ? 2 : 1;
}

}  // namespace

BOOST_AUTO_TEST_CASE(writes_reach_both_stores_and_logs_hold_descriptors,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    constexpr std::uint64_t writes = 8;
    std::vector<kh::GroupCommand> sent;
    for (std::uint64_t i = 0; i < writes; ++i) {
        sent.push_back(write(i * 3, 2, data_seed + i));
        BOOST_REQUIRE(c.submit(*l, kh::encode_command(sent.back())));
    }
    c.run(settle_time);
    for (const std::uint64_t id : {1U, 2U}) {
        for (const auto& w : sent) {
            BOOST_CHECK(c.read(id, w.lba, w.blocks) == w.payload);
        }
        BOOST_CHECK_EQUAL(c.members[id - 1].group->apply_mark() > seed_index, true);
    }
    for (const std::uint64_t id : {1U, 2U, 3U}) {
        auto stored = c.stored_commands(id);
        BOOST_CHECK_EQUAL(stored.size(), writes);
        for (const auto& s : stored) {
            BOOST_CHECK(s.is_descriptor());
            BOOST_CHECK(s.payload.empty());
        }
    }
    // Applied everywhere: no read waits.
    BOOST_CHECK_EQUAL(c.members[l->get_node_id() - 1].group->read_gate(0, 30).wait_for_index, 0U);
}

BOOST_AUTO_TEST_CASE(layouts_commit_through_the_log_on_every_member,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    constexpr std::uint32_t su = 1U << 20U;
    const auto f = khold_test::frame(khold_test::layout(2, column_blocks * 2, block_size, su, 2));
    auto cmd = c.members[l->get_node_id() - 1].group->layout_command(f);
    BOOST_REQUIRE(cmd.has_value());
    BOOST_REQUIRE(c.submit(*l, kh::encode_command(*cmd)));
    c.run(settle_time);
    for (const std::uint64_t id : {1U, 2U, 3U}) {
        BOOST_CHECK_EQUAL(c.members[id - 1].group->layout_epoch(), 2U);
        BOOST_CHECK(c.members[id - 1].group->admit(2, khold_test::attachment_id,
                                                   khold_test::generation, kh::Access::write) ==
                    ak::proto::HoldV2Status::ok);
    }
}

BOOST_AUTO_TEST_CASE(a_cut_follower_lags_and_converges, *boost::unit_test::timeout(120)) {
    cluster c;
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    const auto leader_id = l->get_node_id();
    const auto follower = other_data(leader_id);
    c.link(leader_id, follower, false);
    // Past the member deadline the follower is recorded lagging and writes
    // commit on the leader and the witness.
    const auto w = write(40, 4, data_seed);
    BOOST_REQUIRE(c.submit(*l, kh::encode_command(w)));
    BOOST_CHECK(c.read(leader_id, 40, 4) == w.payload);
    c.link(leader_id, follower, true);
    BOOST_REQUIRE(wait_until([&] {
        c.tick();
        return c.members[follower - 1].group->apply_mark() >=
               c.members[leader_id - 1].group->apply_mark();
    }));
    BOOST_CHECK(c.read(follower, 40, 4) == w.payload);
}

BOOST_AUTO_TEST_CASE(new_leader_reconciles_before_serving, *boost::unit_test::timeout(180)) {
    cluster c;
    auto* l = c.elect();
    BOOST_REQUIRE(l != nullptr);
    const auto old_leader = l->get_node_id();
    const auto heir = other_data(old_leader);
    const auto base = write(0, 4, data_seed);
    BOOST_REQUIRE(c.submit(*l, kh::encode_command(base)));
    c.run(settle_time);

    // The old leader writes on alone (cut from both), then loses power: its
    // entries never commit, but they landed in place on its drive.
    c.isolate(old_leader);
    [[maybe_unused]] auto f = l->submit_command(kh::encode_command(write(2, 4, data_seed + 1)),
                                                std::chrono::milliseconds{200});
    c.run(std::chrono::milliseconds{100});
    c.crash(old_leader);
    c.heal();
    c.isolate(old_leader);

    auto* nl = c.elect();
    BOOST_REQUIRE(nl != nullptr);
    BOOST_REQUIRE_EQUAL(nl->get_node_id(), heir);
    auto& g = *c.members[heir - 1].group;
    auto plan = g.begin_reconcile();
    BOOST_REQUIRE(plan.has_value());
    for (const auto& cmd : plan->commands) {
        BOOST_REQUIRE(c.submit(*nl, kh::encode_command(cmd)));
    }
    c.run(settle_time);
    BOOST_CHECK(g.reconciling().empty());

    // The old leader returns after power loss: its unapplied entries are
    // suspect; the heir reconciles them on report, and both converge on
    // the committed bytes.
    // Its blocks that do not hold their newest entry's bytes are suspect
    // at once; the rest become suspect when the heir's log truncates the
    // entry that never committed.
    c.restart(old_leader, data_seed);
    c.heal();
    auto& back = *c.members[old_leader - 1].group;
    BOOST_REQUIRE(wait_until([&] {
        c.tick();
        return c.log_tail(old_leader) == c.log_tail(heir);
    }));
    auto reported = back.suspect();
    BOOST_CHECK(!reported.empty());
    g.add_member_suspect(reported);
    auto plan2 = g.begin_reconcile();
    BOOST_REQUIRE(plan2.has_value());
    BOOST_CHECK(plan2->needs_peer.empty());  // the heir's own blocks are good
    for (const auto& cmd : plan2->commands) {
        BOOST_REQUIRE(c.submit(*nl, kh::encode_command(cmd)));
    }
    BOOST_REQUIRE(wait_until([&] {
        c.tick();
        return back.suspect().empty();
    }));
    c.run(settle_time);
    BOOST_CHECK(c.read(heir, 0, 8) == c.read(old_leader, 0, 8));
    BOOST_CHECK(c.read(heir, 0, 4) == base.payload);
    BOOST_CHECK(c.members[old_leader - 1].group->suspect().empty());
}
