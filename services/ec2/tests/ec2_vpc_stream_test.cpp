// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// VPC streams in the network group (`.kiro/specs/ec2-controller-scale/`
// task 2, Requirements 1.1, 1.3, 1.5 and 1.6): the records pass
// antikythera's own checks and sort as it sorts them; a change costs one
// signature whatever the number of members; changes coalesce over the
// window, a barrier cuts at once, and a delta lists what a record names
// before the record; a diff too big for a delta becomes a snapshot; the
// mode moves either way; stale proposals change nothing; and, as a
// property, across random changes, leader changes, lost proposals and
// replicas restored from snapshots, a member following the signed frames
// always holds a consistent VPC and ends with the committed state.

#define BOOST_TEST_MODULE ec2_vpc_stream_test
#include <boost/test/unit_test.hpp>

#include "ec2_stream_test_support.hpp"

#include <kythira/ec2/ec2_vpc_stream_frames.hpp>

#include "proto/vpc_stream.hpp"

#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
using namespace kythira::ec2::stream_test;

BOOST_AUTO_TEST_CASE(records_pass_antikythera_checks_and_sort_like_it) {
    group w;
    w.make_vpc();
    BOOST_REQUIRE(w.net(ec2::associate_vpc_cidr_command{
                            std::string{k_account}, w.vpc, w.id(), {0x0b000000, 16}})
                      .ok());
    const auto a = w.make_subnet(1);
    const auto b = w.make_subnet(2);
    const auto [nic1, att1] = w.make_nic(a, 7);
    const auto [nic2, att2] = w.make_nic(b, 8);
    // A custom table with a route to nic2, and one to a NIC that is not
    // attached (left out of the stream: a blackhole).
    const auto table = w.id();
    BOOST_REQUIRE(
        w.net(ec2::create_route_table_command{std::string{k_account}, table, w.vpc}).ok());
    ec2::put_route_command r;
    r._account = std::string{k_account};
    r._table_id = table;
    r._family = 4;
    r._prefix = {0xc0, 0xa8, 0, 0};
    r._length = 16;
    r._interface_id = nic2;
    BOOST_REQUIRE(w.net(r).ok());
    ec2::create_interface_command loose;
    loose._account = std::string{k_account};
    loose._interface_id = w.id();
    loose._subnet_id = b;
    BOOST_REQUIRE(w.net(loose).ok());
    r._prefix = {0xc0, 0xa9, 0, 0};
    r._interface_id = loose._interface_id;
    BOOST_REQUIRE(w.net(r).ok());
    BOOST_REQUIRE(
        w.net(ec2::associate_route_table_command{std::string{k_account}, w.id(), table, b}).ok());

    ec2::local_signer ls;
    const auto k = key(ls);
    BOOST_TEST(w.on(true)._sequence == 1U);
    ec2::vpc_stream_cutter cutter;
    const auto step = cutter.step(w.g, w.propose(), ls, k, 0);
    BOOST_TEST(step._snapshots == 1U);
    BOOST_TEST(step._signatures == 1U);  // one part
    auto frames = ec2::build_snapshot_frames(w.s(), k._key_id);
    BOOST_REQUIRE(frames.has_value());
    BOOST_REQUIRE(frames->size() == 1U);
    const auto f = open(frames->front(), k);
    BOOST_TEST(f.lookup);
    BOOST_TEST(f.vni == 4242U);
    BOOST_TEST(f.incarnation == 1U);
    BOOST_TEST(f.to_sequence == 1U);
    std::map<int, int> per_type;
    for (const auto& rec : f.records) {
        ++per_type[static_cast<int>(rec.type)];
        BOOST_TEST((ec2::stream_sort_key(static_cast<ec2::stream_type>(rec.type), rec.body) ==
                    p::detail::stream_sort_key(rec.type, rec.body)));
    }
    BOOST_TEST(per_type[1] == 2);  // the two attached NICs, not the loose one
    BOOST_TEST(per_type[2] == 2);
    BOOST_TEST(per_type[3] == 0);  // no IPv6 on the subnets
    BOOST_TEST(per_type[4] == 1);
    BOOST_TEST(per_type[5] == 2);
    BOOST_TEST(per_type[6] == 2);
    // Each table's local routes (two IPv4 blocks and the IPv6 block) and
    // the one to nic2.
    BOOST_TEST(per_type[7] == 7);
    member m;
    m.follow(w.s(), k);
    BOOST_TEST(m.sequence == 1U);
    BOOST_TEST((m.state == ec2::vpc_stream_records(w.g.network(), *w.g.network().find_vpc(w.vpc),
                                                   w.s()._settings)));
}

BOOST_AUTO_TEST_CASE(one_signature_per_change_whatever_the_members) {
    group w;
    w.make_vpc();
    const auto a = w.make_subnet(1);
    for (std::uint64_t server = 1; server <= 200; ++server) {
        (void)w.make_nic(a, server);
    }
    ec2::local_signer ls;
    const auto k = key(ls);
    counting_signer cs{ls};
    (void)w.on();
    ec2::vpc_stream_cutter cutter;
    (void)cutter.step(w.g, w.propose(), cs, k, 0);
    BOOST_TEST(cs._calls == 1U);  // the snapshot: one part
    cs._calls = 0;
    // One more NIC: 201 members, one delta, one signature.
    (void)w.make_nic(a, 201);
    BOOST_TEST((cutter.step(w.g, w.propose(), cs, k, 1000)._cuts == 0U));  // first seen
    const auto st = cutter.step(w.g, w.propose(), cs, k, 1100);
    BOOST_TEST(st._cuts == 1U);
    BOOST_TEST(cs._calls == 1U);
    BOOST_TEST(w.s()._sequence == 2U);
    BOOST_TEST(w.s()._deltas.back()._records.size() == 2U);  // NIC + its address
}

BOOST_AUTO_TEST_CASE(window_coalesces_and_barriers_cut_at_once) {
    group w;
    w.make_vpc(false);
    ec2::local_signer ls;
    const auto k = key(ls);
    (void)w.on();
    ec2::vpc_stream_cutter cutter{{._window_ms = 100}};
    (void)cutter.step(w.g, w.propose(), ls, k, 0);
    const auto start = w.s()._sequence;
    // Subnet, NIC and its address inside one window: one delta, ordered.
    const auto a = w.make_subnet(1);
    (void)cutter.step(w.g, w.propose(), ls, k, 10);
    const auto [nic, att] = w.make_nic(a, 5);
    BOOST_TEST((cutter.step(w.g, w.propose(), ls, k, 60)._cuts == 0U));
    BOOST_TEST((cutter.step(w.g, w.propose(), ls, k, 110)._cuts == 1U));
    BOOST_REQUIRE(w.s()._sequence == start + 1);
    const auto& d = w.s()._deltas.back();
    std::vector<ec2::stream_type> order;
    for (const auto& r : d._records) {
        order.push_back(r._type);
    }
    BOOST_TEST((order == std::vector<ec2::stream_type>{ec2::stream_type::subnet,
                                                       ec2::stream_type::nic_binding,
                                                       ec2::stream_type::ipv4_address}));
    // Detach: the address goes before the NIC.
    BOOST_REQUIRE(w.net(ec2::detach_interface_command{std::string{k_account}, att}).ok());
    cutter.barrier(w.vpc);
    BOOST_TEST((cutter.step(w.g, w.propose(), ls, k, 111)._cuts == 1U));
    const auto& gone = w.s()._deltas.back()._records;
    BOOST_REQUIRE(gone.size() == 2U);
    BOOST_TEST((gone[0]._type == ec2::stream_type::ipv4_address));
    BOOST_TEST((gone[1]._type == ec2::stream_type::nic_binding));
    BOOST_TEST((gone[1]._op == ec2::stream_op::remove));
    BOOST_TEST(gone[1]._body.size() == 8U);
    // The window is clamped to a second.
    ec2::vpc_stream_cutter slow{{._window_ms = 60'000}};
    (void)w.make_nic(a, 6);
    BOOST_TEST((slow.step(w.g, w.propose(), ls, k, 200)._cuts == 0U));
    BOOST_TEST((slow.step(w.g, w.propose(), ls, k, 1200)._cuts == 1U));
}

BOOST_AUTO_TEST_CASE(a_diff_too_big_becomes_a_snapshot) {
    group w;
    w.make_vpc(false);
    const auto a = w.make_subnet(1);
    ec2::local_signer ls;
    const auto k = key(ls);
    (void)w.on();
    ec2::vpc_stream_cutter cutter{{._max_records = 1000}};
    (void)cutter.step(w.g, w.propose(), ls, k, 0);
    member m;
    m.follow(w.s(), k);
    BOOST_REQUIRE(m.sequence == 1U);
    // A cut limited to 3 records against 10 NICs (20 records).
    for (std::uint64_t s = 1; s <= 10; ++s) {
        (void)w.make_nic(a, s);
    }
    const auto r =
        w.stream(ec2::cut_stream_command{._vpc_id = w.vpc, ._expect = 1, ._max_records = 3});
    BOOST_TEST(r._skipped);
    BOOST_TEST(!r._cut);
    BOOST_TEST(r._sequence == 2U);
    BOOST_TEST(w.s()._need_snapshot);
    BOOST_TEST(w.s()._deltas.empty());
    const auto st = cutter.step(w.g, w.propose(), ls, k, 5);
    BOOST_TEST(st._snapshots == 1U);
    m.follow(w.s(), k);
    BOOST_TEST(m.sequence == 2U);
    BOOST_TEST(m.snapshots == 2U);
    BOOST_TEST(m.state == w.s()._cut);
}

BOOST_AUTO_TEST_CASE(mode_moves_either_way) {
    group w;
    w.make_vpc(false);
    const auto a = w.make_subnet(1);
    (void)w.make_nic(a, 1);
    ec2::local_signer ls;
    const auto k = key(ls);
    BOOST_TEST(!w.g.streaming(w.vpc));
    BOOST_TEST((w.stream(ec2::cut_stream_command{._vpc_id = w.vpc})._status ==
                ec2::stream_status::not_found));
    BOOST_TEST(w.on()._sequence == 1U);
    BOOST_TEST(w.g.streaming(w.vpc));
    BOOST_TEST(w.on()._sequence == 1U);  // a retry changes nothing
    ec2::vpc_stream_cutter cutter;
    (void)cutter.step(w.g, w.propose(), ls, k, 0);
    (void)w.make_nic(a, 2);
    cutter.barrier(w.vpc);
    (void)cutter.step(w.g, w.propose(), ls, k, 1);
    BOOST_TEST(w.s()._sequence == 2U);
    // Back to frames: deltas and snapshot dropped, the sequence kept.
    (void)w.stream(ec2::set_stream_mode_command{._vpc_id = w.vpc, ._on = false});
    BOOST_TEST(!w.g.streaming(w.vpc));
    BOOST_TEST(w.s()._sequence == 2U);
    BOOST_TEST(!w.s()._snapshot.has_value());
    (void)w.make_nic(a, 3);
    BOOST_TEST((cutter.step(w.g, w.propose(), ls, k, 2)._cuts == 0U));
    // On again: a newer sequence and a snapshot of the state now.
    BOOST_TEST(w.on()._sequence == 3U);
    (void)cutter.step(w.g, w.propose(), ls, k, 3);
    member m;
    m.sequence = 2;  // a member still at the old stream's sequence
    m.follow(w.s(), k);
    BOOST_TEST(m.sequence == 3U);
    BOOST_TEST((m.state == ec2::vpc_stream_records(w.g.network(), *w.g.network().find_vpc(w.vpc),
                                                   w.s()._settings)));
}

BOOST_AUTO_TEST_CASE(stale_proposals_change_nothing) {
    group w;
    w.make_vpc(false);
    const auto a = w.make_subnet(1);
    ec2::local_signer ls;
    const auto k = key(ls);
    (void)w.on();
    (void)w.make_nic(a, 1);
    BOOST_TEST(w.stream(ec2::cut_stream_command{._vpc_id = w.vpc, ._expect = 1})._cut);
    // The deposed leader's cut for the same sequence arrives late.
    (void)w.make_nic(a, 2);
    const auto late = w.stream(ec2::cut_stream_command{._vpc_id = w.vpc, ._expect = 1});
    BOOST_TEST((late._status == ec2::stream_status::stale));
    BOOST_TEST(w.s()._sequence == 2U);
    BOOST_TEST(w.g.cut_due(w.s()));
    // Two leaders sign delta 2; the first signature stays.
    const auto& d = w.s()._deltas.back();
    auto c = ec2::sign_stream_delta(ls, k, w.s(), d);
    BOOST_REQUIRE(c.has_value());
    auto other = *c;
    other._signature[0] ^= std::byte{1};
    (void)w.stream(*c);
    (void)w.stream(other);
    BOOST_TEST((w.s()._deltas.back()._signature == c->_signature));
    // A refused signature leaves the frame for the next step (here the
    // snapshot the stream wanted since it was turned on, which covers the
    // cut deltas).
    counting_signer cs{ls};
    cs._refuse = true;
    ec2::vpc_stream_cutter cutter;
    cutter.barrier(w.vpc);
    const auto st = cutter.step(w.g, w.propose(), cs, k, 0);
    BOOST_TEST(st._cuts == 1U);
    BOOST_TEST(st._snapshots == 1U);
    BOOST_TEST(st._sign_failures >= 1U);
    BOOST_REQUIRE(w.s()._snapshot.has_value());
    BOOST_TEST(!w.s()._snapshot->signed_());
    cs._refuse = false;
    (void)cutter.step(w.g, w.propose(), cs, k, 1);
    BOOST_TEST(w.s()._snapshot->signed_());
    // Bytes that are not a stream command.
    std::vector<std::byte> junk{std::byte{ec2::k_stream_command_tag}, std::byte{9}};
    BOOST_TEST((ec2::decode_stream_result(w.commit(junk))._status == ec2::stream_status::invalid));
}

BOOST_AUTO_TEST_CASE(live_everywhere_follows_members_reports) {
    group w;
    w.make_vpc(false);
    const auto a = w.make_subnet(1);
    (void)w.make_nic(a, 1);
    const auto [nic2, att2] = w.make_nic(a, 2);
    (void)w.on();
    BOOST_TEST(!w.g.live_everywhere(w.vpc, 1));
    (void)w.stream(ec2::stream_applied_command{._vpc_id = w.vpc, ._server_id = 1, ._sequence = 1});
    BOOST_TEST(!w.g.live_everywhere(w.vpc, 1));
    // A non-member's report does not count; a report past the sequence
    // counts only up to it.
    (void)w.stream(ec2::stream_applied_command{._vpc_id = w.vpc, ._server_id = 9, ._sequence = 1});
    (void)w.stream(ec2::stream_applied_command{._vpc_id = w.vpc, ._server_id = 2, ._sequence = 7});
    BOOST_TEST(w.g.live_everywhere(w.vpc, 1));
    BOOST_TEST(!w.g.live_everywhere(w.vpc, 2));
    BOOST_TEST(w.s()._applied.at(2) == 1U);
    // need_snapshot from a member asks for one.
    (void)w.stream(ec2::stream_applied_command{
        ._vpc_id = w.vpc, ._server_id = 1, ._sequence = 1, ._need_snapshot = true});
    BOOST_TEST(w.s()._need_snapshot);
    // Servers that left, and reports from non-members, are pruned at the
    // next cut.
    BOOST_REQUIRE(w.net(ec2::detach_interface_command{std::string{k_account}, att2}).ok());
    BOOST_TEST(w.s()._applied.contains(9));
    (void)w.stream(ec2::cut_stream_command{._vpc_id = w.vpc, ._expect = w.s()._sequence});
    BOOST_TEST(!w.s()._applied.contains(2));
    BOOST_TEST(!w.s()._applied.contains(9));
    BOOST_TEST(w.s()._applied.contains(1));
    BOOST_TEST((w.stream(ec2::stream_applied_command{._vpc_id = w.vpc})._status ==
                ec2::stream_status::invalid));
}

// The property: random network changes, cutter steps at random times,
// leader changes (a fresh cutter, sometimes with lost proposals in
// between), replicas restored from the group's snapshot and replaying
// the log, and members joining late. Every replica matches the primary;
// sequences are contiguous; every member that follows the signed frames
// holds a consistent VPC after every frame and ends at the committed
// state.
BOOST_AUTO_TEST_CASE(property_order_survives_leader_changes) {
    for (std::uint64_t seed = 1; seed <= 12; ++seed) {
        std::mt19937_64 rng{seed};
        group w;
        w.make_vpc(seed % 2 == 0);
        ec2::local_signer ls;
        const auto k = key(ls);
        (void)w.on();
        auto cutter = std::make_unique<ec2::vpc_stream_cutter>(
            ec2::vpc_stream_cutter_config{._window_ms = 50, ._snapshot_every = 8});
        std::vector<member> members(3);
        std::map<std::uint64_t, std::uint64_t> attachments;  // interface -> attachment
        std::map<std::uint64_t, std::uint64_t> loose;        // detached interfaces -> subnet
        std::vector<std::uint64_t> routes_to;                // interfaces routes point at
        std::int64_t now = 0;
        std::uint64_t last_seq = w.s()._sequence;
        for (int step = 0; step < 600; ++step) {
            now += static_cast<std::int64_t>(rng() % 40);
            switch (rng() % 9) {
                case 0:
                    if (w.subnets.size() < 6) {
                        (void)w.make_subnet(static_cast<std::uint32_t>(w.subnets.size() + 1));
                    }
                    break;
                case 1:
                case 2:
                    if (!w.subnets.empty()) {
                        const auto [i, a] =
                            w.make_nic(w.subnets[rng() % w.subnets.size()], 1 + rng() % 20);
                        attachments[i] = a;
                    }
                    break;
                case 3:
                    if (!attachments.empty()) {
                        auto it = attachments.begin();
                        std::advance(it, static_cast<std::ptrdiff_t>(rng() % attachments.size()));
                        BOOST_REQUIRE(
                            w.net(ec2::detach_interface_command{std::string{k_account}, it->second})
                                .ok());
                        loose[it->first] = 0;
                        attachments.erase(it);
                    }
                    break;
                case 4:
                    if (!loose.empty() &&
                        std::ranges::find(routes_to, loose.begin()->first) == routes_to.end()) {
                        (void)w.net(ec2::delete_interface_command{std::string{k_account},
                                                                  loose.begin()->first});
                        loose.erase(loose.begin());
                    }
                    break;
                case 5:
                    if (!attachments.empty()) {
                        ec2::put_route_command r;
                        r._account = std::string{k_account};
                        r._table_id = w.main_table;
                        r._family = 4;
                        r._prefix = {0xc0, static_cast<std::uint8_t>(rng() % 200), 0, 0};
                        r._length = 16;
                        r._interface_id = attachments.begin()->first;
                        r._replace = rng() % 2 == 0;
                        if (w.net(r).ok()) {
                            routes_to.push_back(r._interface_id);
                        }
                    }
                    break;
                case 6: {
                    // A leader change: the new cutter knows nothing; the old
                    // one's proposal for a sequence already cut is stale.
                    const auto seq = w.s()._sequence;
                    cutter = std::make_unique<ec2::vpc_stream_cutter>(
                        ec2::vpc_stream_cutter_config{._window_ms = 50, ._snapshot_every = 8});
                    if (seq > 1) {
                        const auto r =
                            w.stream(ec2::cut_stream_command{._vpc_id = w.vpc, ._expect = seq - 1});
                        BOOST_REQUIRE((r._status == ec2::stream_status::stale));
                    }
                    break;
                }
                case 7: {
                    // A replica from the group's snapshot plus the log tail.
                    const auto at = w.log.size() - std::min<std::size_t>(w.log.size(), rng() % 20);
                    ec2::vpc_stream_group replay;
                    for (std::size_t i = 0; i < at; ++i) {
                        (void)replay.apply(w.log[i], i + 1);
                    }
                    ec2::vpc_stream_group replica;
                    replica.restore_from_snapshot(replay.get_state(), at);
                    for (std::size_t i = at; i < w.log.size(); ++i) {
                        (void)replica.apply(w.log[i], i + 1);
                    }
                    BOOST_REQUIRE(replica.get_state() == w.g.get_state());
                    break;
                }
                default: {
                    (void)cutter->step(w.g, w.propose(), ls, k, now);
                    // Sequences only grow, one at a time per delta.
                    const auto& s = w.s();
                    BOOST_REQUIRE(s._sequence >= last_seq);
                    for (std::size_t i = 1; i < s._deltas.size(); ++i) {
                        BOOST_REQUIRE(s._deltas[i]._from == s._deltas[i - 1]._to + 1);
                    }
                    last_seq = s._sequence;
                    members[rng() % members.size()].follow(s, k);
                    break;
                }
            }
        }
        // Settle: cut and sign everything, then every member catches up.
        cutter->barrier(w.vpc);
        (void)cutter->step(w.g, w.propose(), ls, k, now + 2000);
        (void)cutter->step(w.g, w.propose(), ls, k, now + 4000);
        const auto want =
            ec2::vpc_stream_records(w.g.network(), *w.g.network().find_vpc(w.vpc), w.s()._settings);
        BOOST_REQUIRE(w.s()._cut == want);
        for (auto& m : members) {
            m.follow(w.s(), k);
            BOOST_TEST(m.sequence == w.s()._sequence);
            BOOST_TEST((m.state == want));
        }
        member late;
        late.follow(w.s(), k);
        BOOST_TEST((late.state == want));
        std::size_t deltas = 0;
        std::size_t snapshots = 0;
        for (const auto& m : members) {
            deltas += m.deltas;
            snapshots += m.snapshots;
        }
        BOOST_TEST_MESSAGE("seed " << seed << ": sequence " << w.s()._sequence << ", "
                                   << want.size() << " records, members took " << deltas
                                   << " deltas and " << snapshots << " snapshots");
        BOOST_TEST(deltas > 0U);
    }
}
