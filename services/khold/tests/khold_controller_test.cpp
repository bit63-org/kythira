// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_controller's volume state machine (task 11; Requirements 6.1, 6.5,
// 6.7 and 18): decisions before acting, layouts and epochs, attachments,
// generations and fencing, keys, growth, deletion and lineage erasure,
// export and restore; then replacements (Requirements 4.4, 9.6, 10.2-10.6):
// failed stores, the resync window, lost servers, ordering and spread,
// drains, full drives, operator moves, abandon and restore.

#define BOOST_TEST_MODULE khold_controller_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/controller.hpp>

#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <vector>

namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
using namespace std::chrono_literals;
using kc::Error;

namespace {

constexpr std::uint64_t gib = std::uint64_t{1} << 30U;

// Records everything; decisions wait in `proposed` until commit_all().
struct FakeTransport final : kc::Transport {
    std::deque<kc::Decision> proposed;
    std::vector<proto::VolumeLayout> layouts;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> deleted;
    std::vector<kc::KeyGrant> keys;
    std::vector<std::uint64_t> destroyed;
    // The order keys and layouts went out: 'k' or 'l'.
    std::vector<char> order;

    auto propose(const kc::Decision& d) -> void override { proposed.push_back(d); }
    auto send_layout(const proto::VolumeLayout& l) -> void override {
        layouts.push_back(l);
        order.push_back('l');
    }
    auto send_volume_deleted(std::uint64_t s, std::uint64_t v) -> void override {
        deleted.emplace_back(s, v);
    }
    auto send_volume_key(const kc::KeyGrant& g) -> void override {
        keys.push_back(g);
        order.push_back('k');
    }
    auto destroy_lineage_key(std::uint64_t l) -> void override { destroyed.push_back(l); }
    std::vector<std::pair<kc::MigrationRecord, bool>> migrations;
    auto migration_changed(const kc::MigrationRecord& m, bool done) -> void override {
        migrations.emplace_back(m, done);
    }
};

struct World {
    FakeTransport t;
    kc::Inventory inv;
    kc::Controller c;
    kc::Time now{0};

    explicit World(std::uint64_t servers = 6, kc::Options options = {}) : c{t, inv, options} {
        for (std::uint64_t id = 1; id <= servers; ++id) {
            kc::StorageServer s;
            s.server_id = id;
            s.port = 7000;
            s.endpoint[15] = static_cast<std::byte>(id);
            s.endpoint[0] = std::byte{0xfd};
            s.link_mbps = 25'000;
            s.drives.push_back({.index = 0,
                                .capacity_bytes = 4096 * gib,
                                .read_iops = 400'000,
                                .write_iops = 200'000});
            inv.set_server(s);
        }
    }

    // Commits every proposal, including ones committing others propose.
    auto commit_all() -> void {
        while (!t.proposed.empty()) {
            auto d = t.proposed.front();
            t.proposed.pop_front();
            c.committed(d, now);
        }
    }

    // Every member reports every group of `volume` applied at its epoch.
    auto report_applied(std::uint64_t volume) -> void {
        const auto* rec = c.volume(volume);
        BOOST_REQUIRE(rec != nullptr);
        for (const auto& g : rec->layout.groups) {
            for (const auto& m : g.members) {
                proto::Report r;
                r.server_id = m.server_id;
                proto::GroupStatus s;
                s.entries.push_back(
                    {.volume_id = volume, .group_id = g.group_id, .epoch = rec->layout.epoch});
                r.body = s;
                c.on_report(r, now);
            }
        }
    }
};

// Bytes reserved over every drive of servers 1..n.
auto total_reserved(const kc::Inventory& inv, std::uint64_t n) -> std::uint64_t {
    std::uint64_t sum = 0;
    for (std::uint64_t id = 1; id <= n; ++id) {
        sum += inv.reserved_bytes(id, 0);
    }
    return sum;
}

auto fault(std::uint64_t reporter, std::uint64_t group, std::uint64_t suspect,
           proto::GroupFaultKind kind) -> proto::Report {
    proto::Report r;
    r.server_id = reporter;
    r.body = proto::GroupFault{.group_id = group, .suspect = suspect, .kind = kind};
    return r;
}

auto spec(std::uint64_t id, std::uint64_t lineage = 0) -> kc::VolumeSpec {
    return {.volume_id = id,
            .lineage_id = lineage == 0 ? id + 1000 : lineage,
            .capacity_blocks = 10 * gib / 4096};
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_volume_exists_once_its_decision_commits, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    // Proposed, not acted on: nothing published, no record yet, and a
    // second decision about it waits.
    BOOST_CHECK_EQUAL(w.t.proposed.size(), 1U);
    BOOST_CHECK(w.t.layouts.empty());
    BOOST_CHECK(w.c.volume(1) == nullptr);
    BOOST_CHECK(w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now).error() == Error::pending);
    BOOST_CHECK(w.c.create_volume(spec(1), w.now).error() == Error::duplicate_volume);
    w.commit_all();
    const auto* rec = w.c.volume(1);
    BOOST_REQUIRE(rec != nullptr);
    BOOST_CHECK_EQUAL(rec->layout.epoch, 1U);
    BOOST_CHECK_EQUAL(rec->layout.groups.size(), 2U);  // 25 GbE general: G_min
    // One layout per member server, each naming its recipient, and each
    // encodes (the transport signs it).
    std::set<std::uint64_t> to;
    for (const auto& l : w.t.layouts) {
        BOOST_CHECK(to.insert(l.server_id).second);
        BOOST_CHECK(proto::encode_volume_layout(l).has_value());
    }
    BOOST_CHECK_GE(to.size(), 3U);
    // Group IDs are unique per volume and index.
    BOOST_CHECK_EQUAL(rec->layout.groups[1].group_id, kc::Controller::group_id_of(1, 1));
}

BOOST_AUTO_TEST_CASE(attach_and_detach_follow_every_group, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    w.t.layouts.clear();
    const auto gen = w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now);
    BOOST_REQUIRE(gen.has_value());
    BOOST_CHECK_EQUAL(*gen, 1U);
    w.t.order.clear();
    w.commit_all();
    // The key goes to the attaching server alone, before any layout.
    BOOST_REQUIRE_EQUAL(w.t.keys.size(), 1U);
    BOOST_CHECK_EQUAL(w.t.keys[0].server_id, 99U);
    BOOST_CHECK_EQUAL(w.t.order.front(), 'k');
    BOOST_CHECK(w.c.key_allowed(99, 1, 10, 1));
    BOOST_CHECK(!w.c.key_allowed(98, 1, 10, 1));
    // Members first: the attaching server gets the layout, and the
    // attachment counts, only once every group reports the epoch (a
    // compute server ahead of its groups would only be told stale_epoch).
    auto to_99 = [&] {
        return std::ranges::count_if(w.t.layouts, [](const auto& l) { return l.server_id == 99; });
    };
    BOOST_CHECK_EQUAL(to_99(), 0);
    BOOST_CHECK(!w.c.attached(1, 10));
    w.now += 5s;
    w.c.tick(w.now);  // members are sent it again; the attachment still waits
    BOOST_CHECK_EQUAL(to_99(), 0);
    w.report_applied(1);
    BOOST_CHECK(w.c.attached(1, 10));
    BOOST_CHECK_EQUAL(to_99(), 1);
    w.now += 5s;
    w.c.tick(w.now);  // once
    BOOST_CHECK_EQUAL(to_99(), 1);

    // A second read-write attachment needs multi-attach.
    BOOST_CHECK(w.c.attach(1, 11, 98, proto::AttachMode::rw, w.now).error() ==
                Error::multi_attach_needed);
    BOOST_REQUIRE(w.c.attach(1, 11, 98, proto::AttachMode::ro, w.now).has_value());
    w.commit_all();

    // Detach retires the generation; fenced once every group commits.
    BOOST_REQUIRE(w.c.detach(1, 10, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(!w.c.key_allowed(99, 1, 10, 1));
    BOOST_CHECK(!w.c.generation_fenced(1, 1));
    w.report_applied(1);
    BOOST_CHECK(w.c.generation_fenced(1, 1));
    BOOST_CHECK_EQUAL(w.c.volume(1)->layout.epoch, 4U);
    // Generations are never reused.
    const auto again = w.c.attach(1, 12, 99, proto::AttachMode::rw, w.now);
    BOOST_REQUIRE(again.has_value());
    BOOST_CHECK_EQUAL(*again, 3U);
}

BOOST_AUTO_TEST_CASE(tick_resends_until_members_report, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    const auto first = w.t.layouts.size();
    w.now += 500ms;
    w.c.tick(w.now);
    BOOST_CHECK_EQUAL(w.t.layouts.size(), first);  // within the retry interval
    w.now += 600ms;
    w.c.tick(w.now);
    BOOST_CHECK_EQUAL(w.t.layouts.size(), first * 2);
    w.report_applied(1);
    w.now += 2s;
    w.c.tick(w.now);
    BOOST_CHECK_EQUAL(w.t.layouts.size(), first * 2);
}

BOOST_AUTO_TEST_CASE(growth_qos_delete_and_erasure, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1, 7), w.now).has_value());
    BOOST_REQUIRE(w.c.create_volume(spec(2, 7), w.now).has_value());  // same lineage
    w.commit_all();
    BOOST_CHECK(w.c.resize(1, 1, w.now).error() == Error::shrink);
    BOOST_REQUIRE(w.c.resize(1, 20 * gib / 4096, w.now).has_value());
    w.commit_all();
    BOOST_CHECK_EQUAL(w.c.volume(1)->layout.capacity_blocks, 20 * gib / 4096);
    BOOST_CHECK(w.c.resize(1, 100'000 * gib / 4096, w.now).error() == Error::no_space);
    BOOST_CHECK(w.c.set_qos(1, {0, 1, 1, 1}, w.now).error() == Error::bad_spec);
    BOOST_REQUIRE(w.c.set_qos(1, {500, 50, 1000, 100}, w.now).has_value());
    w.commit_all();
    BOOST_CHECK_EQUAL(w.c.volume(1)->layout.qos.iops, 500U);

    BOOST_REQUIRE(w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.c.delete_volume(1, w.now).error() == Error::attached);
    BOOST_REQUIRE(w.c.detach(1, 10, w.now).has_value());
    w.commit_all();
    BOOST_REQUIRE(w.c.delete_volume(1, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.c.volume(1) == nullptr);
    BOOST_CHECK(!w.t.deleted.empty());
    BOOST_CHECK(w.t.destroyed.empty());  // volume 2 still holds lineage 7
    BOOST_REQUIRE(w.c.delete_volume(2, w.now).has_value());
    w.commit_all();
    BOOST_REQUIRE_EQUAL(w.t.destroyed.size(), 1U);
    BOOST_CHECK_EQUAL(w.t.destroyed[0], 7U);
    BOOST_CHECK(w.c.lineage_erased(7));
    BOOST_CHECK(w.c.create_volume(spec(3, 7), w.now).error() == Error::erased_lineage);
}

BOOST_AUTO_TEST_CASE(export_and_restore_rebuild_the_controller, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    BOOST_REQUIRE(w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now).has_value());
    w.commit_all();
    BOOST_REQUIRE(w.c.detach(1, 10, w.now).has_value());
    w.commit_all();
    const auto state = w.c.export_state();
    const auto reserved = w.inv.reserved_bytes(1, 0) + w.inv.reserved_bytes(2, 0) +
                          w.inv.reserved_bytes(3, 0) + w.inv.reserved_bytes(4, 0);

    // A new leader: fresh inventory and controller, restored from state.
    FakeTransport t2;
    kc::Inventory inv2;
    for (std::uint64_t id = 1; id <= 6; ++id) {
        inv2.set_server(*w.inv.server(id));
    }
    kc::Controller c2{t2, inv2};
    c2.restore(state);
    BOOST_CHECK(c2.export_state() == state);
    BOOST_CHECK_EQUAL(inv2.reserved_bytes(1, 0) + inv2.reserved_bytes(2, 0) +
                          inv2.reserved_bytes(3, 0) + inv2.reserved_bytes(4, 0),
                      reserved);
    // It resends what nobody reported, and keeps generations moving on.
    c2.tick(kc::Time{5000});
    BOOST_CHECK(!t2.layouts.empty());
    const auto gen = c2.attach(1, 11, 99, proto::AttachMode::rw, kc::Time{5000});
    BOOST_REQUIRE(gen.has_value());
    BOOST_CHECK_EQUAL(*gen, 2U);

    // An abandoned first layout gives its reservation back.
    BOOST_REQUIRE(w.c.create_volume(spec(5), w.now).has_value());
    const auto before = w.inv.reserved_bytes(5, 0) + w.inv.reserved_bytes(6, 0);
    w.c.abandoned(w.t.proposed.back());
    w.t.proposed.pop_back();
    BOOST_CHECK_LE(w.inv.reserved_bytes(5, 0) + w.inv.reserved_bytes(6, 0), before);
    BOOST_CHECK(w.c.create_volume(spec(5), w.now).has_value());
}

// ---- replacements, moves and drains (Requirements 4.4, 9.6, 10.2-10.6) ----

BOOST_AUTO_TEST_CASE(a_failed_store_is_replaced_and_released_once_in_sync,
                     *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    const auto reserved = total_reserved(w.inv, 6);
    const auto g0 = w.c.volume(1)->layout.groups[0];
    const auto leader = w.c.volume(1)->leaders[0];
    // The other data replica's store fails.
    std::uint64_t victim = 0;
    std::uint8_t victim_drive = 0;
    for (const auto& m : g0.members) {
        if (m.kind == proto::MemberKind::data && m.server_id != leader) {
            victim = m.server_id;
            victim_drive = m.drive;
        }
    }
    BOOST_REQUIRE(victim != 0);
    w.c.on_report(fault(leader, g0.group_id, victim, proto::GroupFaultKind::media_error), w.now);
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    const auto d = w.t.proposed.front();
    BOOST_REQUIRE_EQUAL(d.retiring.size(), 1U);
    BOOST_CHECK_EQUAL(d.retiring[0].member.server_id, victim);
    BOOST_CHECK_EQUAL(d.retiring[0].source, leader);
    BOOST_CHECK(w.c.last_moves().at({g0.group_id, victim}) == kc::MoveReason::store_failed);
    const auto& ng = d.layout->groups[0];
    BOOST_CHECK(std::ranges::find(ng.members, victim, &proto::LayoutMember::server_id) ==
                ng.members.end());
    BOOST_CHECK_EQUAL(ng.members.size(), g0.members.size());
    // Ascending server IDs, distinct servers: the layout still encodes.
    BOOST_CHECK(proto::encode_volume_layout(*d.layout).has_value());
    // The old column stays reserved beside the new one.
    const auto column = 10 * gib / w.c.volume(1)->layout.groups.size();
    BOOST_CHECK_EQUAL(total_reserved(w.inv, 6), reserved + column);
    w.commit_all();
    BOOST_CHECK_EQUAL(w.c.rebuilding(), 1U);
    BOOST_CHECK_GE(w.inv.reserved_bytes(victim, victim_drive), column);
    // Nothing more to do while the rebuild runs.
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    // Every member in sync on the new layout: the old column is released.
    w.report_applied(1);
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_CHECK_EQUAL(w.c.rebuilding(), 0U);
    BOOST_CHECK_EQUAL(total_reserved(w.inv, 6), reserved);
    BOOST_CHECK(w.t.proposed.empty());
}

BOOST_AUTO_TEST_CASE(silence_alone_moves_nothing_and_lagging_waits_for_the_window,
                     *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    const auto& g0 = w.c.volume(1)->layout.groups[0];
    const auto group = g0.group_id;
    const auto leader = w.c.volume(1)->leaders[0];
    std::uint64_t quiet = 0;
    for (const auto& m : g0.members) {
        if (m.server_id != leader) {
            quiet = m.server_id;
            break;
        }
    }
    // Requirement 9.6: silent to the controller only.
    w.now += 20s;
    w.c.tick(w.now);
    BOOST_CHECK(w.c.server_health(quiet, w.now) == kc::ServerHealth::unreachable_from_controller);
    BOOST_CHECK(w.t.proposed.empty());
    // Its leader holds it lagging: still nothing until the resync window
    // (15 minutes) passes.
    w.c.on_report(fault(leader, group, quiet, proto::GroupFaultKind::lagging), w.now);
    w.now += 14min;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    // Back in time: caught up, and the window starts over next time.
    w.c.on_report(fault(leader, group, quiet, proto::GroupFaultKind::caught_up), w.now);
    w.c.on_report(fault(leader, group, quiet, proto::GroupFaultKind::lagging), w.now);
    w.now += 14min;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    w.now += 2min;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    BOOST_CHECK(w.c.last_moves().at({group, quiet}) == kc::MoveReason::lagging);
}

BOOST_AUTO_TEST_CASE(a_lost_server_rebuilds_spread_and_fewest_in_sync_first,
                     *boost::unit_test::timeout(60)) {
    kc::Options o;
    o.max_rebuilds_per_server = 1;
    World w{12, o};
    for (std::uint64_t v = 1; v <= 8; ++v) {
        BOOST_REQUIRE(w.c.create_volume(spec(v), w.now).has_value());
        w.commit_all();
        w.report_applied(v);
    }
    // The most loaded server is lost.
    std::uint64_t lost = 0;
    std::size_t most = 0;
    std::map<std::uint64_t, std::size_t> held;
    for (std::uint64_t v = 1; v <= 8; ++v) {
        for (const auto& g : w.c.volume(v)->layout.groups) {
            for (const auto& m : g.members) {
                if (++held[m.server_id] > most) {
                    most = held[m.server_id];
                    lost = m.server_id;
                }
            }
        }
    }
    BOOST_REQUIRE_GE(most, 2U);
    BOOST_REQUIRE(w.c.declare_lost(lost, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.c.server_health(lost, w.now) == kc::ServerHealth::lost);
    BOOST_CHECK(!w.inv.server(lost)->accepts);
    // Round after round: each server sources or receives at most one
    // rebuild at once, targets spread, and the lost server empties.
    std::set<std::uint64_t> targets;
    std::set<std::uint64_t> sources;
    for (int round = 0; round < 40 && !w.c.drained(lost); ++round) {
        w.now += 1s;
        w.c.tick(w.now);
        std::map<std::uint64_t, std::size_t> busy;
        for (const auto& d : w.t.proposed) {
            for (const auto& r : d.retiring) {
                BOOST_CHECK_EQUAL(r.member.server_id, lost);
                BOOST_CHECK_NE(r.replacement, lost);
                ++busy[r.replacement];
                ++busy[r.source];
                targets.insert(r.replacement);
                sources.insert(r.source);
                BOOST_CHECK(proto::encode_volume_layout(*d.layout).has_value());
            }
        }
        for (const auto& [_, n] : busy) {
            BOOST_CHECK_LE(n, 1U);
        }
        w.commit_all();
        for (std::uint64_t v = 1; v <= 8; ++v) {
            w.report_applied(v);
        }
    }
    BOOST_CHECK(w.c.drained(lost));
    BOOST_CHECK_GE(targets.size(), 2U);
    BOOST_CHECK_GE(sources.size(), 2U);
    BOOST_CHECK_EQUAL(w.c.rebuilding(), 0U);
}

BOOST_AUTO_TEST_CASE(fewest_in_sync_replicas_go_first, *boost::unit_test::timeout(30)) {
    kc::Options o;
    o.max_rebuilds_per_server = 1;
    World w{4, o};
    // One volume, G = 2, on four servers: two groups share members.
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    const auto rec = *w.c.volume(1);
    // Both groups lose a data replica to a failed store; in group 1 the
    // remaining data replica is also lagging (no in-sync copy left), so
    // only group 0 can rebuild, while in group 1 the move waits (9.8).
    const auto& a = rec.layout.groups[0];
    const auto& b = rec.layout.groups[1];
    auto other_data = [&](const proto::StripeGroup& g, std::uint64_t not_this) {
        for (const auto& m : g.members) {
            if (m.kind == proto::MemberKind::data && m.server_id != not_this) {
                return m.server_id;
            }
        }
        return std::uint64_t{0};
    };
    const auto la = rec.leaders[0];
    const auto lb = rec.leaders[1];
    w.c.on_report(fault(la, a.group_id, other_data(a, la), proto::GroupFaultKind::media_error),
                  w.now);
    w.c.on_report(fault(lb, b.group_id, other_data(b, lb), proto::GroupFaultKind::media_error),
                  w.now);
    w.c.on_report(fault(lb, b.group_id, lb, proto::GroupFaultKind::lagging), w.now);
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    const auto& d = w.t.proposed.front();
    BOOST_REQUIRE_EQUAL(d.retiring.size(), 1U);
    BOOST_CHECK_EQUAL(d.retiring[0].group, 0U);
}

BOOST_AUTO_TEST_CASE(a_drain_empties_the_server_and_keeps_replica_counts,
                     *boost::unit_test::timeout(60)) {
    World w{8};
    for (std::uint64_t v = 1; v <= 3; ++v) {
        BOOST_REQUIRE(w.c.create_volume(spec(v), w.now).has_value());
        w.commit_all();
        w.report_applied(v);
    }
    const auto target = w.c.volume(1)->layout.groups[0].members[0].server_id;
    BOOST_CHECK(!w.c.drained(target));
    BOOST_REQUIRE(w.c.drain(target, w.now).has_value());
    BOOST_CHECK(w.c.server_health(target, w.now) == kc::ServerHealth::ok);  // not committed yet
    w.commit_all();
    BOOST_CHECK(w.c.server_health(target, w.now) == kc::ServerHealth::draining);
    for (int round = 0; round < 40 && !w.c.drained(target); ++round) {
        w.now += 1s;
        w.c.tick(w.now);
        w.commit_all();
        for (std::uint64_t v = 1; v <= 3; ++v) {
            w.report_applied(v);
        }
    }
    BOOST_CHECK(w.c.drained(target));
    for (std::uint64_t v = 1; v <= 3; ++v) {
        for (const auto& g : w.c.volume(v)->layout.groups) {
            BOOST_CHECK_EQUAL(g.members.size(), 3U);
        }
    }
    BOOST_CHECK_EQUAL(w.inv.reserved_bytes(target, 0), 0U);
    // New placements avoid it until it is undrained.
    BOOST_REQUIRE(w.c.create_volume(spec(9), w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.inv.reserved_bytes(target, 0) == 0);
    BOOST_REQUIRE(w.c.undrain(target, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.inv.server(target)->accepts);
    BOOST_CHECK(w.c.server_health(target, w.now) == kc::ServerHealth::ok);
}

BOOST_AUTO_TEST_CASE(a_full_drive_sheds_one_group_at_a_time, *boost::unit_test::timeout(30)) {
    World w;
    for (std::uint64_t v = 1; v <= 3; ++v) {
        BOOST_REQUIRE(w.c.create_volume(spec(v), w.now).has_value());
        w.commit_all();
        w.report_applied(v);
    }
    // The server holding the most columns reports its drive 95 % used.
    std::map<std::uint64_t, std::size_t> held;
    for (std::uint64_t v = 1; v <= 3; ++v) {
        for (const auto& g : w.c.volume(v)->layout.groups) {
            for (const auto& m : g.members) {
                if (m.kind == proto::MemberKind::data) {
                    ++held[m.server_id];
                }
            }
        }
    }
    const auto full =
        std::ranges::max_element(held, {}, [](const auto& kv) { return kv.second; })->first;
    BOOST_REQUIRE_GE(held[full], 2U);
    proto::Report r;
    r.server_id = full;
    proto::Capacity cap;
    cap.link_mbps = 25'000;
    cap.drives.push_back({.drive = 0,
                          .capacity_bytes = 4096 * gib,
                          .allocated_bytes = 3900 * gib,
                          .read_iops = 400'000,
                          .write_iops = 200'000});
    r.body = cap;
    w.c.on_report(r, w.now);
    w.now += 1s;
    w.c.tick(w.now);
    std::size_t moves = 0;
    for (const auto& d : w.t.proposed) {
        for (const auto& x : d.retiring) {
            BOOST_CHECK_EQUAL(x.member.server_id, full);
            ++moves;
        }
    }
    BOOST_CHECK_EQUAL(moves, 1U);
    // While that move runs, no second one starts off the same drive.
    w.commit_all();
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    // Once it is done, the next group moves.
    for (std::uint64_t v = 1; v <= 3; ++v) {
        w.report_applied(v);
    }
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_CHECK_EQUAL(w.t.proposed.size(), 1U);
}

BOOST_AUTO_TEST_CASE(replacements_survive_restore_and_abandon_gives_space_back,
                     *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    const auto reserved = total_reserved(w.inv, 6);
    const auto& g0 = w.c.volume(1)->layout.groups[0];
    const auto leader = w.c.volume(1)->leaders[0];
    // An operator move of the preferred leader: leadership (and its
    // budget) passes to the other data replica, which is the source.
    BOOST_CHECK(w.c.move_replica(1, 0, 77).error() == Error::unknown_member);
    BOOST_REQUIRE(w.c.move_replica(1, 0, leader).has_value());
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    auto d = w.t.proposed.front();
    BOOST_CHECK(w.c.last_moves().at({g0.group_id, leader}) == kc::MoveReason::requested);
    BOOST_CHECK_NE(d.leaders[0], leader);
    BOOST_CHECK_EQUAL(d.retiring[0].source, d.leaders[0]);
    // Abandoned: the reservations are as before, and the request stands.
    w.c.abandoned(d);
    w.t.proposed.clear();
    BOOST_CHECK_EQUAL(total_reserved(w.inv, 6), reserved);
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    w.commit_all();
    BOOST_REQUIRE(w.c.drain(6, w.now).has_value());
    w.commit_all();
    const auto state = w.c.export_state();
    BOOST_CHECK_EQUAL(state.volumes[0].retiring.size(), 1U);
    BOOST_CHECK(state.draining == std::vector<std::uint64_t>{6});
    const auto held = total_reserved(w.inv, 6);
    BOOST_CHECK_GT(held, reserved);

    FakeTransport t2;
    kc::Inventory inv2;
    for (std::uint64_t id = 1; id <= 6; ++id) {
        auto s = *w.inv.server(id);
        s.accepts = true;
        inv2.set_server(s);
    }
    kc::Controller c2{t2, inv2};
    c2.restore(state);
    BOOST_CHECK(c2.export_state() == state);
    BOOST_CHECK_EQUAL(total_reserved(inv2, 6), held);
    BOOST_CHECK(!inv2.server(6)->accepts);
}

// ---- mirror migrations (task 18) ----------------------------------------

namespace {

constexpr std::uint64_t mig = 5;

auto khold_end(std::uint64_t v) -> kc::MirrorEnd {
    return {proto::MirrorBackend::khold, v};
}
auto hold_end(std::uint64_t v) -> kc::MirrorEnd {
    return {proto::MirrorBackend::hold, v};
}

// Commits what is proposed, every end reports it applied, and the
// controller ticks: one step of a migration.
auto step(World& w, std::initializer_list<std::uint64_t> volumes) -> void {
    w.commit_all();
    for (const auto v : volumes) {
        if (w.c.volume(v) != nullptr) {
            w.report_applied(v);
        }
    }
    w.now += 10ms;
    w.c.tick(w.now);
    w.commit_all();
}

// The initiator of `attachment` on `server` reports that it writes to
// both ends, naming the target `volume`.
auto report_mirroring(World& w, std::uint64_t server, std::uint64_t attachment,
                      std::uint64_t volume, std::uint32_t generation) -> void {
    proto::Report r;
    r.server_id = server;
    r.body = proto::AttachmentStatus{.attachment_id = attachment,
                                     .volume_id = volume,
                                     .generation = generation,
                                     .state = proto::AttachmentState::mirroring};
    w.c.on_report(r, w.now);
}

auto state_of(const World& w) -> kc::MigrationState {
    const auto* m = w.c.migration(mig);
    BOOST_REQUIRE(m != nullptr);
    return m->state;
}

}  // namespace

BOOST_AUTO_TEST_CASE(khold_to_khold_attached_runs_every_state, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    BOOST_REQUIRE(w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now).has_value());
    w.commit_all();
    w.report_applied(1);

    auto target = spec(2, w.c.volume(1)->layout.lineage_id);
    BOOST_CHECK(w.c.start_migration({.id = mig, .source = khold_end(1), .target = khold_end(2)},
                                    w.now)
                    .error() == Error::bad_spec);  // a khold target needs its spec
    BOOST_REQUIRE(
        w.c.start_migration(
               {.id = mig, .source = khold_end(1), .target = khold_end(2), .target_volume = target},
               w.now)
            .has_value());
    w.commit_all();
    BOOST_CHECK(state_of(w) == kc::MigrationState::prepare);
    // Prepare: the target exists, a mirror target with the source's
    // attachments; the source is marked; both name the other.
    const auto* t = w.c.volume(2);
    const auto* s = w.c.volume(1);
    BOOST_REQUIRE(t != nullptr);
    BOOST_CHECK(t->layout.attachments == s->layout.attachments);
    BOOST_CHECK((t->layout.flags & proto::layout_flags::mirror_target) != 0);
    BOOST_CHECK((s->layout.flags & proto::layout_flags::mirror_source) != 0);
    BOOST_CHECK(t->layout.mirror.peer_volume == 1 && s->layout.mirror.peer_volume == 2);
    BOOST_CHECK(s->layout.mirror.phase == proto::MirrorPhase::prepare);
    BOOST_CHECK(proto::encode_volume_layout(w.c.layout_for(*t, 1)).has_value());
    BOOST_CHECK(proto::encode_volume_layout(w.c.layout_for(*s, 1)).has_value());
    // Frozen while it migrates.
    BOOST_CHECK(w.c.attach(1, 11, 98, proto::AttachMode::ro, w.now).error() == Error::migrating);
    BOOST_CHECK(w.c.detach(2, 10, w.now).error() == Error::migrating);
    BOOST_CHECK(w.c.delete_volume(2, w.now).error() == Error::migrating);
    // Nothing moves on until both ends report the state's epoch.
    w.c.tick(w.now);
    BOOST_CHECK(state_of(w) == kc::MigrationState::prepare);

    step(w, {1, 2});  // -> mirror (attached)
    BOOST_CHECK(state_of(w) == kc::MigrationState::mirror);
    BOOST_CHECK(w.c.volume(1)->layout.mirror.phase == proto::MirrorPhase::mirror);
    BOOST_CHECK(w.c.copy_complete(mig, w.now).error() == Error::bad_state);
    report_mirroring(w, 99, 10, 2, 1);
    step(w, {1, 2});  // -> copy
    BOOST_CHECK(state_of(w) == kc::MigrationState::copy);
    BOOST_CHECK(w.c.volume(2)->layout.mirror.phase == proto::MirrorPhase::copy);

    // The copier's marks are committed.
    BOOST_REQUIRE(w.c.copy_progress(mig, 1000).has_value());
    w.commit_all();
    BOOST_CHECK_EQUAL(w.c.migration(mig)->copied_blocks, 1000U);
    BOOST_REQUIRE(w.c.copy_progress(mig, 500).has_value());  // never backwards
    BOOST_CHECK(w.t.proposed.empty());

    // Cut-over: the target alone, the source's attachments fenced; then
    // the source goes.
    step(w, {1, 2});
    BOOST_REQUIRE(w.c.copy_complete(mig, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(state_of(w) == kc::MigrationState::cut_over);
    BOOST_CHECK(w.c.stop_migration(mig).error() == Error::bad_state);
    t = w.c.volume(2);
    s = w.c.volume(1);
    BOOST_CHECK_EQUAL(t->layout.flags & proto::layout_flags::mirror_target, 0U);
    BOOST_CHECK(t->layout.mirror == proto::LayoutMirror{});
    BOOST_CHECK_EQUAL(t->layout.attachments.size(), 1U);
    BOOST_CHECK(s->layout.attachments.empty());
    BOOST_CHECK(!w.c.generation_fenced(1, 1));
    w.report_applied(1);
    BOOST_CHECK(w.c.generation_fenced(1, 1));
    step(w, {1, 2});
    BOOST_CHECK(w.c.migration(mig) == nullptr);
    BOOST_CHECK(w.c.volume(1) == nullptr);
    BOOST_CHECK(w.c.volume(2) != nullptr);
    BOOST_CHECK(!w.c.lineage_erased(w.c.volume(2)->layout.lineage_id));  // the target holds it
    BOOST_REQUIRE(!w.t.migrations.empty());
    BOOST_CHECK(w.t.migrations.back().second);
    // Free again: the target takes attachments.
    BOOST_CHECK(w.c.attach(2, 11, 98, proto::AttachMode::ro, w.now).has_value());
}

BOOST_AUTO_TEST_CASE(a_detached_volume_skips_the_mirror, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    step(w, {1});
    BOOST_REQUIRE(w.c.start_migration({.id = mig,
                                       .source = khold_end(1),
                                       .target = khold_end(2),
                                       .target_volume = spec(2, w.c.volume(1)->layout.lineage_id)},
                                      w.now)
                      .has_value());
    step(w, {1, 2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::copy);
    BOOST_CHECK(!w.c.migration(mig)->attached);
}

BOOST_AUTO_TEST_CASE(stop_before_cut_over_keeps_the_source, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    BOOST_REQUIRE(w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now).has_value());
    step(w, {1});
    BOOST_REQUIRE(w.c.start_migration({.id = mig,
                                       .source = khold_end(1),
                                       .target = khold_end(2),
                                       .target_volume = spec(2, w.c.volume(1)->layout.lineage_id)},
                                      w.now)
                      .has_value());
    step(w, {1, 2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::mirror);
    BOOST_REQUIRE(w.c.stop_migration(mig).has_value());
    w.commit_all();
    BOOST_CHECK(state_of(w) == kc::MigrationState::stop);
    BOOST_CHECK(w.c.volume(2)->layout.attachments.empty());
    BOOST_CHECK(w.c.volume(1)->layout.mirror == proto::LayoutMirror{});
    BOOST_CHECK_EQUAL(w.c.volume(1)->layout.flags & proto::layout_flags::mirror_source, 0U);
    step(w, {1, 2});
    BOOST_CHECK(w.c.migration(mig) == nullptr);
    BOOST_CHECK(w.c.volume(2) == nullptr);
    BOOST_REQUIRE(w.c.volume(1) != nullptr);
    BOOST_CHECK_EQUAL(w.c.volume(1)->layout.attachments.size(), 1U);
}

// The members applying the mirror epoch says nothing about the
// initiators: one that has not opened the target yet writes only to the
// source, and a write the copier already read past would be lost at
// cut-over. Copy starts once every attachment reported mirroring, from
// its own server, for its own generation, naming the target.
BOOST_AUTO_TEST_CASE(copy_waits_for_every_initiator_to_mirror, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    step(w, {1});
    BOOST_REQUIRE(w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now).has_value());
    step(w, {1});
    BOOST_REQUIRE(w.c.attach(1, 11, 98, proto::AttachMode::ro, w.now).has_value());
    step(w, {1});
    BOOST_REQUIRE_EQUAL(w.c.volume(1)->layout.attachments.size(), 2U);
    BOOST_REQUIRE(w.c.start_migration({.id = mig,
                                       .source = khold_end(1),
                                       .target = khold_end(2),
                                       .target_volume = spec(2, w.c.volume(1)->layout.lineage_id)},
                                      w.now)
                      .has_value());
    report_mirroring(w, 99, 10, 2, 1);  // too early: not in mirror yet
    step(w, {1, 2});
    BOOST_REQUIRE(state_of(w) == kc::MigrationState::mirror);
    // Both ends applied mirror; today's controller would copy now.
    step(w, {1, 2});
    step(w, {1, 2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::mirror);
    // Reports that prove nothing about these initiators.
    report_mirroring(w, 97, 10, 2, 1);  // another server
    report_mirroring(w, 99, 10, 2, 7);  // another generation
    report_mirroring(w, 99, 10, 1, 1);  // the source
    report_mirroring(w, 99, 12, 2, 1);  // no such attachment
    step(w, {1, 2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::mirror);
    // One of two is not enough.
    report_mirroring(w, 99, 10, 2, 1);
    step(w, {1, 2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::mirror);
    // A new leader has heard nothing: it waits for the initiators to say
    // it again (they do on every layout it sends them).
    {
        FakeTransport t2;
        kc::Controller c2{t2, w.inv};
        c2.restore(w.c.export_state());
        for (int i = 0; i < 3; ++i) {
            c2.tick(w.now + std::chrono::milliseconds{10 * (i + 1)});
        }
        BOOST_CHECK(c2.migration(mig)->state == kc::MigrationState::mirror);
        BOOST_CHECK(t2.proposed.empty() || std::ranges::none_of(t2.proposed, [](const auto& d) {
                        return d.kind == kc::Decision::Kind::migration;
                    }));
    }
    report_mirroring(w, 98, 11, 2, 2);
    step(w, {1, 2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::copy);
}

BOOST_AUTO_TEST_CASE(a_new_leader_resumes_at_the_committed_mark, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    step(w, {1});
    BOOST_REQUIRE(w.c.start_migration({.id = mig,
                                       .source = khold_end(1),
                                       .target = khold_end(2),
                                       .target_volume = spec(2, w.c.volume(1)->layout.lineage_id)},
                                      w.now)
                      .has_value());
    step(w, {1, 2});
    BOOST_REQUIRE(w.c.copy_progress(mig, 4096).has_value());
    w.commit_all();
    const auto state = w.c.export_state();
    BOOST_REQUIRE_EQUAL(state.migrations.size(), 1U);

    FakeTransport t2;
    kc::Controller c2{t2, w.inv};
    c2.restore(state);
    BOOST_REQUIRE(c2.migration(mig) != nullptr);
    BOOST_CHECK_EQUAL(c2.migration(mig)->copied_blocks, 4096U);
    BOOST_CHECK(c2.migration(mig)->state == kc::MigrationState::copy);
    BOOST_CHECK(c2.migrating(1) && c2.migrating(2));
    BOOST_CHECK(c2.export_state() == state);
}

BOOST_AUTO_TEST_CASE(hold_to_khold_waits_for_the_hold_end, *boost::unit_test::timeout(30)) {
    World w;
    const proto::VolumeAttachment att{10, 99, 3, proto::AttachMode::rw};
    auto target = spec(2);
    BOOST_REQUIRE(w.c.start_migration({.id = mig,
                                       .source = hold_end(50),
                                       .target = khold_end(2),
                                       .target_volume = target,
                                       .capacity_blocks = target.capacity_blocks,
                                       .attachments = {att}},
                                      w.now)
                      .has_value());
    step(w, {2});
    // The target holds the hold volume's attachment, generation and all;
    // the hold end has not said it is ready, so nothing moves.
    BOOST_REQUIRE(w.c.volume(2) != nullptr);
    BOOST_REQUIRE_EQUAL(w.c.volume(2)->layout.attachments.size(), 1U);
    BOOST_CHECK(w.c.volume(2)->layout.attachments.front() == att);
    BOOST_CHECK(w.c.volume(2)->layout.mirror.peer_backend == proto::MirrorBackend::hold);
    BOOST_CHECK(state_of(w) == kc::MigrationState::prepare);
    BOOST_REQUIRE(!w.t.migrations.empty());
    BOOST_CHECK(w.t.migrations.back().first.source == hold_end(50));
    w.c.hold_end_ready(mig, kc::MigrationState::prepare);
    step(w, {2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::mirror);
    w.c.hold_end_ready(mig, kc::MigrationState::mirror);
    step(w, {2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::mirror);  // the initiator has not said
    report_mirroring(w, 99, 10, 2, 3);
    step(w, {2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::copy);
    w.c.hold_end_ready(mig, kc::MigrationState::copy);
    step(w, {2});
    BOOST_REQUIRE(w.c.copy_complete(mig, w.now).has_value());
    step(w, {2});
    BOOST_CHECK(state_of(w) == kc::MigrationState::cut_over);
    w.c.hold_end_ready(mig, kc::MigrationState::cut_over);  // hold fenced its side
    step(w, {2});
    BOOST_CHECK(w.c.migration(mig) == nullptr);
    BOOST_REQUIRE(w.c.volume(2) != nullptr);
    BOOST_CHECK_EQUAL(w.c.volume(2)->layout.attachments.size(), 1U);
    // New generations continue past the hold volume's.
    const auto gen = w.c.attach(2, 11, 98, proto::AttachMode::ro, w.now);
    BOOST_REQUIRE(gen.has_value());
    BOOST_CHECK_EQUAL(*gen, 4U);
}

// A migration's khold end that no longer serves goes, but when the end
// that serves is on hold the lineage lives on there: deleting the
// lineage's last khold volume must not erase it, or its key would be
// destroyed under the hold volume (and the lineage closed to a migration
// back). Both ways: khold to hold cut over, and hold to khold stopped.
BOOST_AUTO_TEST_CASE(a_volume_moved_onto_hold_keeps_its_lineage, *boost::unit_test::timeout(30)) {
    World w;
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    step(w, {1});
    const auto lineage = w.c.volume(1)->layout.lineage_id;
    BOOST_REQUIRE(
        w.c.start_migration({.id = mig, .source = khold_end(1), .target = hold_end(60)}, w.now)
            .has_value());
    w.c.hold_end_ready(mig, kc::MigrationState::prepare);
    step(w, {1});
    BOOST_REQUIRE(state_of(w) == kc::MigrationState::copy);  // detached: no mirror
    w.c.hold_end_ready(mig, kc::MigrationState::copy);
    step(w, {1});
    BOOST_REQUIRE(w.c.copy_complete(mig, w.now).has_value());
    step(w, {1});
    BOOST_REQUIRE(state_of(w) == kc::MigrationState::cut_over);
    w.c.hold_end_ready(mig, kc::MigrationState::cut_over);
    step(w, {1});
    step(w, {});
    BOOST_CHECK(w.c.migration(mig) == nullptr);
    BOOST_CHECK(w.c.volume(1) == nullptr);
    BOOST_CHECK(w.t.destroyed.empty());
    BOOST_CHECK(!w.c.lineage_erased(lineage));

    // Back from hold, stopped midway: the khold target goes, hold serves.
    const proto::VolumeAttachment att{10, 99, 3, proto::AttachMode::rw};
    auto target = spec(2, lineage);
    BOOST_REQUIRE(w.c.start_migration({.id = mig + 1,
                                       .source = hold_end(60),
                                       .target = khold_end(2),
                                       .target_volume = target,
                                       .capacity_blocks = target.capacity_blocks,
                                       .attachments = {att}},
                                      w.now)
                      .has_value());
    step(w, {2});
    BOOST_REQUIRE(w.c.volume(2) != nullptr);
    BOOST_REQUIRE(w.c.stop_migration(mig + 1).has_value());
    w.c.hold_end_ready(mig + 1, kc::MigrationState::stop);
    step(w, {2});
    step(w, {});
    BOOST_CHECK(w.c.migration(mig + 1) == nullptr);
    BOOST_CHECK(w.c.volume(2) == nullptr);
    BOOST_CHECK(w.t.destroyed.empty());
    BOOST_CHECK(!w.c.lineage_erased(lineage));

    // An ordinary delete of the lineage's last khold volume still erases
    // it (khold to khold keeps it on the target, as before).
    BOOST_REQUIRE(w.c.create_volume(spec(3, lineage), w.now).has_value());
    step(w, {3});
    BOOST_REQUIRE(w.c.delete_volume(3, w.now).has_value());
    step(w, {});
    BOOST_CHECK(w.c.lineage_erased(lineage));
    BOOST_CHECK(w.t.destroyed == std::vector<std::uint64_t>{lineage});
}

// An initiator learns that a mirror is over from the khold end's layout
// that drops its mirror flag (antikythera's NetworkConfigs::
// mirror_outcome): a target's that drops the attachment says stop, a
// source's that drops it says cut-over. With hold at the other end that
// layout is the only word, so it must reach the attachment's server even
// though it no longer lists the attachment; before, it went to members
// alone and the guest kept writing to an end that fenced it.
BOOST_AUTO_TEST_CASE(a_layout_that_drops_the_attachment_reaches_its_server,
                     *boost::unit_test::timeout(30)) {
    const auto dropped_for = [](const World& w, std::uint64_t volume) {
        return std::ranges::any_of(w.t.layouts, [&](const proto::VolumeLayout& l) {
            return l.server_id == 99 && l.volume_id == volume && l.attachments.empty() &&
                   (l.flags &
                    (proto::layout_flags::mirror_source | proto::layout_flags::mirror_target)) == 0;
        });
    };
    {
        // hold -> khold, stopped: the target's layout without it.
        World w;
        const proto::VolumeAttachment att{10, 99, 3, proto::AttachMode::rw};
        auto target = spec(2);
        BOOST_REQUIRE(w.c.start_migration({.id = mig,
                                           .source = hold_end(50),
                                           .target = khold_end(2),
                                           .target_volume = target,
                                           .capacity_blocks = target.capacity_blocks,
                                           .attachments = {att}},
                                          w.now)
                          .has_value());
        step(w, {2});
        BOOST_CHECK(std::ranges::any_of(w.t.layouts, [](const proto::VolumeLayout& l) {
            return l.server_id == 99 && l.volume_id == 2 && l.attachments.size() == 1;
        }));
        BOOST_REQUIRE(w.c.stop_migration(mig).has_value());
        w.c.hold_end_ready(mig, kc::MigrationState::stop);
        step(w, {2});
        BOOST_CHECK(dropped_for(w, 2));
    }
    {
        // khold -> hold, cut over: the source's layout without it.
        World w;
        BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
        step(w, {1});
        BOOST_REQUIRE(w.c.attach(1, 10, 99, proto::AttachMode::rw, w.now).has_value());
        step(w, {1});
        BOOST_REQUIRE(
            w.c.start_migration({.id = mig, .source = khold_end(1), .target = hold_end(60)}, w.now)
                .has_value());
        w.c.hold_end_ready(mig, kc::MigrationState::prepare);
        step(w, {1});
        BOOST_REQUIRE(state_of(w) == kc::MigrationState::mirror);
        w.c.hold_end_ready(mig, kc::MigrationState::mirror);
        report_mirroring(w, 99, 10, 60, 1);
        step(w, {1});
        BOOST_REQUIRE(state_of(w) == kc::MigrationState::copy);
        w.c.hold_end_ready(mig, kc::MigrationState::copy);
        step(w, {1});
        BOOST_REQUIRE(w.c.copy_complete(mig, w.now).has_value());
        step(w, {1});
        BOOST_REQUIRE(state_of(w) == kc::MigrationState::cut_over);
        BOOST_CHECK(w.c.volume(1)->layout.attachments.empty());
        BOOST_CHECK(dropped_for(w, 1));
    }
}

// Task 32, Requirement 22.6: a host fault is the loss of the host's one
// khold node, whatever its placement; an unknown host is refused.
BOOST_AUTO_TEST_CASE(a_lost_host_loses_its_node, *boost::unit_test::timeout(30)) {
    World w;
    for (std::uint64_t id = 1; id <= 6; ++id) {
        auto s = *w.inv.server(id);
        s.host_id = 500 + id;
        s.placement = id % 2 == 0 ? kc::NodePlacement::service_vm : kc::NodePlacement::linux_host;
        BOOST_REQUIRE(w.inv.set_server(s));
    }
    BOOST_REQUIRE(w.c.create_volume(spec(1), w.now).has_value());
    w.commit_all();
    w.report_applied(1);
    const auto none = w.c.declare_host_lost(999, w.now);
    BOOST_REQUIRE(!none.has_value());
    BOOST_CHECK(none.error() == kc::Error::unknown_server);
    BOOST_REQUIRE(w.c.declare_host_lost(504, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.c.server_health(4, w.now) == kc::ServerHealth::lost);
    BOOST_CHECK(w.c.server_health(3, w.now) == kc::ServerHealth::ok);
    BOOST_CHECK(!w.inv.server(4)->accepts);
}
