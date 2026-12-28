// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold's half of metal's host link (task 33): join, refresh, drain and
// absence over the controller library, as metal's registry leader calls
// them on every pass (metal-host-lifecycle Requirements 8.1-8.5, 10.1-10.7
// and 12.3).

#define BOOST_TEST_MODULE khold_host_link_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/host_link.hpp>

#include <algorithm>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
using namespace std::chrono_literals;
using kc::HostState;
using kc::LinkStatus;

namespace {

constexpr std::uint64_t gib = std::uint64_t{1} << 30U;

// Server N runs on metal host 100 + N.
constexpr auto host_of(std::uint64_t server) -> std::uint64_t {
    return 100 + server;
}

struct FakeTransport final : kc::Transport {
    std::deque<kc::Decision> proposed;
    auto propose(const kc::Decision& d) -> void override { proposed.push_back(d); }
    auto send_layout(const proto::VolumeLayout&) -> void override {}
    auto send_volume_deleted(std::uint64_t, std::uint64_t) -> void override {}
    auto send_volume_key(const kc::KeyGrant&) -> void override {}
    auto destroy_lineage_key(std::uint64_t) -> void override {}
    auto migration_changed(const kc::MigrationRecord&, bool) -> void override {}
};

struct World {
    FakeTransport t;
    kc::Inventory inv;
    kc::Controller c;
    kc::HostLink link;
    kc::Time now{0};

    explicit World(std::uint64_t servers = 6) : c{t, inv}, link{c, inv} {
        for (std::uint64_t id = 1; id <= servers; ++id) {
            add_server(id);
        }
    }

    auto add_server(std::uint64_t id) -> void {
        kc::StorageServer s;
        s.server_id = id;
        s.host_id = host_of(id);
        s.port = 7000;
        s.endpoint[15] = static_cast<std::byte>(id);
        s.endpoint[0] = std::byte{0xfd};
        s.link_mbps = 25'000;
        s.drives.push_back({.index = 0,
                            .capacity_bytes = 4096 * gib,
                            .read_iops = 400'000,
                            .write_iops = 200'000});
        BOOST_REQUIRE(inv.set_server(s).has_value());
    }

    auto commit_all() -> void {
        while (!t.proposed.empty()) {
            auto d = t.proposed.front();
            t.proposed.pop_front();
            c.committed(d, now);
        }
    }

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

    auto create(std::uint64_t volume) -> void {
        BOOST_REQUIRE(c.create_volume({.volume_id = volume,
                                       .lineage_id = volume + 1000,
                                       .capacity_blocks = 10 * gib / 4096},
                                      now)
                          .has_value());
        commit_all();
        report_applied(volume);
    }

    // One pass of the controller: tick, commit, every member in sync.
    auto settle(std::uint64_t volumes) -> void {
        now += 1s;
        link.tick(now);
        c.tick(now);
        commit_all();
        for (std::uint64_t v = 1; v <= volumes; ++v) {
            report_applied(v);
        }
    }
};

auto facts(std::uint64_t host, HostState state, std::string rack = {}) -> kc::HostFacts {
    return {.host_id = host,
            .state = state,
            .rack = std::move(rack),
            .spine = "spine-a",
            .power_domain = "pdu-" + std::to_string(host)};
}

auto fault(std::uint64_t reporter, std::uint64_t group, std::uint64_t suspect,
           proto::GroupFaultKind kind) -> proto::Report {
    proto::Report r;
    r.server_id = reporter;
    r.body = proto::GroupFault{.group_id = group, .suspect = suspect, .kind = kind};
    return r;
}

// The other data member of group 0 of `volume`, and the group.
auto other_data(const kc::Controller& c, std::uint64_t volume, std::uint64_t server)
    -> std::uint64_t {
    for (const auto& m : c.volume(volume)->layout.groups[0].members) {
        if (m.kind == proto::MemberKind::data && m.server_id != server) {
            return m.server_id;
        }
    }
    return 0;
}

auto first_data(const kc::Controller& c, std::uint64_t volume) -> std::uint64_t {
    for (const auto& m : c.volume(volume)->layout.groups[0].members) {
        if (m.kind == proto::MemberKind::data) {
            return m.server_id;
        }
    }
    return 0;
}

}  // namespace

BOOST_AUTO_TEST_CASE(failure_domains_are_stable_nonzero_numbers) {
    BOOST_CHECK_EQUAL(kc::domain_id(""), 0U);
    BOOST_CHECK_NE(kc::domain_id("rack-1"), 0U);
    BOOST_CHECK_EQUAL(kc::domain_id("rack-1"), kc::domain_id("rack-1"));
    BOOST_CHECK_NE(kc::domain_id("rack-1"), kc::domain_id("rack-2"));
    static_assert(kc::domain_id("spine-a") != 0);
}

BOOST_AUTO_TEST_CASE(a_join_waits_for_the_node_and_placement_waits_for_in_service,
                     *boost::unit_test::timeout(30)) {
    World w{6};
    // Host 107 has no khold node yet: the join waits for it to enroll.
    const auto early = w.link.join(facts(host_of(7), HostState::before_service, "r7"), w.now);
    BOOST_CHECK(early.status == LinkStatus::pending);
    BOOST_CHECK(w.t.proposed.empty());
    // It reports; the next pass applies what metal said: its rack, and a
    // cordon, since the host is not in service yet (8.3).
    w.add_server(7);
    w.link.tick(w.now);
    BOOST_CHECK_EQUAL(w.inv.server(7)->rack, kc::domain_id("r7"));
    BOOST_CHECK_EQUAL(w.inv.server(7)->spine, kc::domain_id("spine-a"));
    BOOST_CHECK_EQUAL(w.inv.server(7)->power, kc::domain_id("pdu-107"));
    w.commit_all();
    BOOST_CHECK(w.c.cordoned(7));
    BOOST_CHECK(!w.inv.server(7)->accepts);
    BOOST_CHECK(w.link.join(facts(host_of(7), HostState::before_service, "r7"), w.now).status ==
                LinkStatus::done);
    // Repeating the same facts proposes nothing more.
    (void)w.link.refresh(facts(host_of(7), HostState::before_service, "r7"), w.now);
    w.link.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    // In service: placements may land there.
    BOOST_CHECK(w.link.refresh(facts(host_of(7), HostState::in_service, "r7"), w.now).status ==
                LinkStatus::done);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    w.commit_all();
    BOOST_CHECK(!w.c.cordoned(7));
    BOOST_CHECK(w.inv.server(7)->accepts);
    BOOST_CHECK(w.c.server_health(7, w.now) != kc::ServerHealth::cordoned);
}

BOOST_AUTO_TEST_CASE(a_cordon_places_nothing_new_and_moves_nothing,
                     *boost::unit_test::timeout(30)) {
    World w{5};
    w.create(1);
    const auto held = first_data(w.c, 1);
    for (std::uint64_t s = 1; s <= 5; ++s) {
        (void)w.link.refresh(facts(host_of(s), HostState::in_service), w.now);
    }
    w.commit_all();
    (void)w.link.refresh(facts(host_of(held), HostState::cordoned), w.now);
    w.commit_all();
    BOOST_CHECK(w.c.server_health(held, w.now) == kc::ServerHealth::cordoned);
    for (int i = 0; i < 5; ++i) {
        w.settle(1);
    }
    // Its replicas stay; nothing new lands on it.
    BOOST_CHECK(!w.c.drained(held));
    BOOST_CHECK_EQUAL(w.c.rebuilding(), 0U);
    const auto before = w.inv.reserved_bytes(held, 0);
    w.create(2);
    BOOST_CHECK_EQUAL(w.inv.reserved_bytes(held, 0), before);
}

BOOST_AUTO_TEST_CASE(a_drain_asks_once_polls_and_finishes_with_replica_counts_kept,
                     *boost::unit_test::timeout(60)) {
    World w{8};
    for (std::uint64_t v = 1; v <= 3; ++v) {
        w.create(v);
    }
    const auto target = first_data(w.c, 1);
    const auto host = host_of(target);
    // The first call asks; repeats while it is in flight propose nothing.
    auto a = w.link.drain(host, false, w.now);
    BOOST_CHECK(a.status == LinkStatus::pending);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    BOOST_CHECK(w.t.proposed.front().kind == kc::Decision::Kind::drain);
    (void)w.link.drain(host, false, w.now);
    BOOST_CHECK_EQUAL(w.t.proposed.size(), 1U);
    w.commit_all();
    BOOST_CHECK(w.c.server_health(target, w.now) == kc::ServerHealth::draining);
    bool saw_moving = false;
    for (int round = 0; round < 60; ++round) {
        a = w.link.drain(host, false, w.now);
        if (a.status != LinkStatus::pending) {
            break;
        }
        saw_moving = saw_moving || a.detail.find("moving") != std::string::npos;
        w.settle(3);
    }
    BOOST_CHECK(saw_moving);
    BOOST_CHECK(a.status == LinkStatus::done);
    BOOST_CHECK(a.degraded.empty());
    BOOST_CHECK(w.c.drained(target));
    BOOST_CHECK_EQUAL(w.inv.reserved_bytes(target, 0), 0U);
    for (std::uint64_t v = 1; v <= 3; ++v) {
        for (const auto& g : w.c.volume(v)->layout.groups) {
            BOOST_CHECK_EQUAL(g.members.size(), 3U);
        }
    }
    // Done stays done.
    BOOST_CHECK(w.link.drain(host, false, w.now).status == LinkStatus::done);
}

BOOST_AUTO_TEST_CASE(a_drain_with_nowhere_to_go_is_refused_and_a_forced_one_reports_casualties,
                     *boost::unit_test::timeout(30)) {
    // Three servers and three-member groups: a drained replica has no
    // server left that its group does not already use (10.5).
    World w{3};
    w.create(1);
    const auto target = first_data(w.c, 1);
    const auto host = host_of(target);
    (void)w.link.drain(host, false, w.now);
    w.commit_all();
    const auto a = w.link.drain(host, false, w.now);
    BOOST_CHECK(a.status == LinkStatus::refused);
    BOOST_CHECK(a.detail.find("no server can take volume 1 group 0") != std::string::npos);
    const auto p = w.c.drain_progress(target);
    BOOST_CHECK_EQUAL(p.stuck(kc::StuckReason::no_target), p.replicas.size());
    // Forced: never refused. The server is declared lost and every group
    // it still held is listed.
    const auto f = w.link.drain(host, true, w.now);
    BOOST_CHECK(f.status == LinkStatus::done);
    BOOST_CHECK_EQUAL(f.degraded.size(), p.replicas.size());
    BOOST_CHECK(std::ranges::find(f.degraded, "volume 1 group 0 data replica") != f.degraded.end());
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    BOOST_CHECK(w.t.proposed.front().kind == kc::Decision::Kind::server_lost);
    w.commit_all();
    BOOST_CHECK(w.c.server_health(target, w.now) == kc::ServerHealth::lost);
    // Asking again does not declare it twice.
    (void)w.link.drain(host, true, w.now);
    BOOST_CHECK(w.t.proposed.empty());
}

BOOST_AUTO_TEST_CASE(a_replica_with_no_other_copy_waits_instead_of_refusing,
                     *boost::unit_test::timeout(30)) {
    World w{6};
    w.create(1);
    const auto target = first_data(w.c, 1);
    const auto other = other_data(w.c, 1, target);
    const auto group = w.c.volume(1)->layout.groups[0].group_id;
    // The other data copy lags: nothing to rebuild from but the target.
    w.c.on_report(fault(target, group, other, proto::GroupFaultKind::lagging), w.now);
    (void)w.link.drain(host_of(target), false, w.now);
    w.commit_all();
    const auto a = w.link.drain(host_of(target), false, w.now);
    BOOST_CHECK(a.status == LinkStatus::pending);
    BOOST_CHECK(a.detail.find("waiting for another copy") != std::string::npos);
    BOOST_CHECK_GE(w.c.drain_progress(target).stuck(kc::StuckReason::no_source), 1U);
}

BOOST_AUTO_TEST_CASE(absence_is_allowed_waits_or_refuses_by_quorum,
                     *boost::unit_test::timeout(30)) {
    World w{6};
    w.create(1);
    const auto target = first_data(w.c, 1);
    const auto other = other_data(w.c, 1, target);
    const auto group = w.c.volume(1)->layout.groups[0].group_id;
    // Everyone in sync: data + witness keep a majority without it.
    BOOST_CHECK(w.link.absence(host_of(target)).status == LinkStatus::done);
    BOOST_CHECK(w.link.absence(host_of(99)).status == LinkStatus::done);  // no node there
    // The other data copy lags: wait for it.
    w.c.on_report(fault(target, group, other, proto::GroupFaultKind::lagging), w.now);
    auto a = w.link.absence(host_of(target));
    BOOST_CHECK(a.status == LinkStatus::pending);
    BOOST_CHECK(a.detail.find("volume 1 group 0") != std::string::npos);
    w.c.on_report(fault(target, group, other, proto::GroupFaultKind::caught_up), w.now);
    BOOST_CHECK(w.link.absence(host_of(target)).status == LinkStatus::done);
    // The other data copy's store failed and no replacement is placed
    // yet: the target holds the only copy, so it may not go.
    w.c.on_report(fault(target, group, other, proto::GroupFaultKind::media_error), w.now);
    a = w.link.absence(host_of(target));
    BOOST_CHECK(a.status == LinkStatus::refused);
    // Once the replacement rebuilds, the answer is to wait for it.
    w.now += 1s;
    w.c.tick(w.now);
    w.commit_all();
    BOOST_CHECK_EQUAL(w.c.rebuilding(), 1U);
    BOOST_CHECK(w.link.absence(host_of(target)).status == LinkStatus::pending);
}

BOOST_AUTO_TEST_CASE(a_lost_host_is_rebuilt_elsewhere_and_returns_only_empty,
                     *boost::unit_test::timeout(60)) {
    World w{6};
    w.create(1);
    const auto target = first_data(w.c, 1);
    const auto host = host_of(target);
    (void)w.link.refresh(facts(host, HostState::lost), w.now);
    w.commit_all();
    BOOST_CHECK(w.c.server_health(target, w.now) == kc::ServerHealth::lost);
    BOOST_CHECK(w.c.cordoned(target));
    // Reprovisioned and back in service before its replicas are rebuilt:
    // it stays lost until nothing names it.
    (void)w.link.refresh(facts(host, HostState::in_service), w.now);
    BOOST_CHECK(w.t.proposed.empty() ||
                std::ranges::none_of(w.t.proposed, [](const kc::Decision& d) {
                    return d.kind == kc::Decision::Kind::server_returned;
                }));
    for (int round = 0; round < 40 && !w.c.drained(target); ++round) {
        w.settle(1);
    }
    BOOST_REQUIRE(w.c.drained(target));
    // The next pass hands it back.
    w.settle(1);
    w.commit_all();
    BOOST_CHECK(w.c.server_health(target, w.now) != kc::ServerHealth::lost);
    BOOST_CHECK(!w.c.cordoned(target));
    BOOST_CHECK(w.inv.server(target)->accepts);
}

BOOST_AUTO_TEST_CASE(an_operator_drain_is_not_undone_by_repeated_passes,
                     *boost::unit_test::timeout(30)) {
    World w{6};
    w.create(1);
    (void)w.link.refresh(facts(host_of(2), HostState::in_service), w.now);
    w.commit_all();
    BOOST_REQUIRE(w.c.drain(2, w.now).has_value());
    w.commit_all();
    // Metal still says in_service; the same facts again change nothing.
    (void)w.link.refresh(facts(host_of(2), HostState::in_service), w.now);
    w.link.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    BOOST_CHECK(w.c.server_health(2, w.now) == kc::ServerHealth::draining);
}

BOOST_AUTO_TEST_CASE(cordons_survive_export_and_restore, *boost::unit_test::timeout(30)) {
    World w{6};
    w.create(1);
    BOOST_REQUIRE(w.c.cordon(3, w.now).has_value());
    w.commit_all();
    const auto state = w.c.export_state();
    BOOST_CHECK(state.cordoned == std::vector<std::uint64_t>{3});
    FakeTransport t2;
    kc::Inventory inv2;
    for (std::uint64_t id = 1; id <= 6; ++id) {
        auto s = *w.inv.server(id);
        s.accepts = true;
        BOOST_REQUIRE(inv2.set_server(s).has_value());
    }
    kc::Controller c2{t2, inv2};
    c2.restore(state);
    BOOST_CHECK(c2.cordoned(3));
    BOOST_CHECK(!inv2.server(3)->accepts);
    BOOST_CHECK(c2.export_state() == state);
}
