// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_controller's recovery mode (.kiro/specs/az-cold-start/ task 12b,
// Requirements 6.2 and 7.1-7.5): entered on a new leader that finds too
// many servers unlinked, or by a drill; while it holds no replica is
// replaced for a failed store, a lag, a drain or a full drive, but what the
// operator asks for still moves; it ends once 95 % of the servers in
// service reported, after 30 minutes, or by the operator, listing the
// servers still silent; and the lag clocks restart at its end, so the
// replicas held lagging all along are not replaced at the next tick. Then
// the hosted controller: start-up from the host's link evidence, a rebuild
// after a failed commit that keeps it, a new leader that judges afresh,
// and its events.

#define BOOST_TEST_MODULE khold_controller_recovery_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/controller.hpp>
#include <kythira/khold/controller/hosted_controller.hpp>

#include <raft/committed_records.hpp>

#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <set>
#include <vector>

namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
using namespace std::chrono_literals;

namespace {

constexpr std::uint64_t gib = std::uint64_t{1} << 30U;

struct FakeTransport final : kc::Transport {
    std::deque<kc::Decision> proposed;
    auto propose(const kc::Decision& d) -> void override { proposed.push_back(d); }
    auto send_layout(const proto::VolumeLayout& /*l*/) -> void override {}
    auto send_volume_deleted(std::uint64_t /*s*/, std::uint64_t /*v*/) -> void override {}
    auto send_volume_key(const kc::KeyGrant& /*g*/) -> void override {}
    auto destroy_lineage_key(std::uint64_t /*l*/) -> void override {}
};

auto storage_server(std::uint64_t id) -> kc::StorageServer {
    kc::StorageServer s;
    s.server_id = id;
    s.port = 7000;
    s.endpoint[0] = std::byte{0xfd};
    s.endpoint[15] = static_cast<std::byte>(id);
    s.host_id = 100 + id;
    s.rack = static_cast<std::uint32_t>(id);
    s.link_mbps = 25'000;
    s.drives.push_back(
        {.index = 0, .capacity_bytes = 4096 * gib, .read_iops = 400'000, .write_iops = 200'000});
    return s;
}

auto spec(std::uint64_t id) -> kc::VolumeSpec {
    return {.volume_id = id, .lineage_id = id + 1000, .capacity_blocks = 10 * gib / 4096};
}

auto heartbeat(std::uint64_t server) -> proto::Report {
    proto::Report r;
    r.server_id = server;
    r.body = proto::GroupStatus{};
    return r;
}

auto fault(std::uint64_t reporter, std::uint64_t group, std::uint64_t suspect,
           proto::GroupFaultKind kind) -> proto::Report {
    proto::Report r;
    r.server_id = reporter;
    r.body = proto::GroupFault{.group_id = group, .suspect = suspect, .kind = kind};
    return r;
}

struct World {
    FakeTransport t;
    kc::Inventory inv;
    kc::Controller c;
    kc::Time now{0};

    explicit World(std::uint64_t servers = 20, kc::Options options = {}) : c{t, inv, options} {
        for (std::uint64_t id = 1; id <= servers; ++id) {
            BOOST_REQUIRE(inv.set_server(storage_server(id)).has_value());
        }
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

    // A volume whose first group has a leader and another data member, the
    // member recovery mode is asked to keep.
    struct Victim {
        std::uint64_t group{0};
        std::uint64_t leader{0};
        std::uint64_t member{0};
    };
    auto volume_with_victim() -> Victim {
        BOOST_REQUIRE(c.create_volume(spec(1), now).has_value());
        commit_all();
        report_applied(1);
        const auto& g0 = c.volume(1)->layout.groups[0];
        Victim v{.group = g0.group_id, .leader = c.volume(1)->leaders[0]};
        for (const auto& m : g0.members) {
            if (m.kind == proto::MemberKind::data && m.server_id != v.leader) {
                v.member = m.server_id;
            }
        }
        BOOST_REQUIRE(v.member != 0);
        return v;
    }

    // Links only the servers in `linked`.
    static auto links(std::set<std::uint64_t> linked) -> std::function<bool(std::uint64_t)> {
        return [linked = std::move(linked)](std::uint64_t id) { return linked.contains(id); };
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(without_evidence_or_with_most_linked_it_does_not_enter,
                     *boost::unit_test::timeout(30)) {
    World w;
    w.c.start_recovery(w.now, {});
    BOOST_CHECK(!w.c.recovering());
    // One of 20 unlinked is 5 %, not more than 5 %.
    std::set<std::uint64_t> linked;
    for (std::uint64_t id = 2; id <= 20; ++id) {
        linked.insert(id);
    }
    World x;
    x.c.start_recovery(x.now, World::links(linked));
    BOOST_CHECK(!x.c.recovering());
    BOOST_CHECK(x.c.take_recovery_events().empty());
    BOOST_CHECK_EQUAL(x.c.recovery().entries, 0U);
}

BOOST_AUTO_TEST_CASE(a_cold_start_holds_replacements_until_the_fleet_reports,
                     *boost::unit_test::timeout(30)) {
    World w;
    const auto v = w.volume_with_victim();
    // A new leader after the outage: only the victim's group leader is
    // linked so far.
    w.c.start_recovery(w.now, World::links({v.leader}));
    BOOST_REQUIRE(w.c.recovering());
    auto events = w.c.take_recovery_events();
    BOOST_REQUIRE_EQUAL(events.size(), 1U);
    BOOST_CHECK(events[0].entered);
    BOOST_CHECK(events[0].entry == raft::recovery_entry::mass_silence_at_start);
    BOOST_CHECK_EQUAL(w.c.recovery().mode.in_service, 20U);
    BOOST_CHECK_EQUAL(w.c.recovery().silent.size(), 20U);

    // Its leader holds the other member lagging past the resync window (15
    // minutes), and another member's store fails: nothing moves.
    w.c.on_report(fault(v.leader, v.group, v.member, proto::GroupFaultKind::lagging), w.now);
    w.now += 16min;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    BOOST_CHECK_EQUAL(w.c.recovery().held, 1U);
    BOOST_CHECK(w.c.recovering());

    // 18 of 20 reported is under 95 %: still held.
    for (std::uint64_t id = 1; id <= 20 && w.c.recovery().mode.reported < 18; ++id) {
        if (id != v.member) {
            w.c.on_report(heartbeat(id), w.now);
        }
    }
    BOOST_CHECK_EQUAL(w.c.recovery().mode.reported, 18U);
    BOOST_CHECK(w.c.recovering());
    // The 19th ends it, the victim still silent.
    std::uint64_t last = 0;
    for (const auto id : w.c.recovery().silent) {
        if (id != v.member) {
            last = id;
        }
    }
    BOOST_REQUIRE(last != 0);
    w.c.on_report(heartbeat(last), w.now);
    BOOST_CHECK(!w.c.recovering());
    events = w.c.take_recovery_events();
    BOOST_REQUIRE_EQUAL(events.size(), 1U);
    BOOST_CHECK(!events[0].entered);
    BOOST_CHECK(events[0].exit == raft::recovery_exit::hosts_reported);
    BOOST_CHECK(events[0].still_silent == std::vector<std::uint64_t>{v.member});
    BOOST_CHECK(w.c.recovery().silent == std::vector<std::uint64_t>{v.member});
    BOOST_CHECK(w.c.recovery().mode.last_exit == raft::recovery_exit::hosts_reported);

    // Requirement 7.4: the lag clock starts at the end, so the victim is
    // not replaced at the next tick but one resync window later.
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    BOOST_CHECK_EQUAL(w.c.recovery().held, 0U);
    w.now += 15min;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    BOOST_CHECK(w.c.last_moves().at({v.group, v.member}) == kc::MoveReason::lagging);
}

BOOST_AUTO_TEST_CASE(failed_stores_drains_and_full_drives_wait_but_the_operator_does_not,
                     *boost::unit_test::timeout(30)) {
    World w;
    const auto v = w.volume_with_victim();
    w.c.begin_recovery(w.now).value();
    BOOST_REQUIRE(w.c.recovering());
    BOOST_CHECK(w.c.recovery().mode.entry == raft::recovery_entry::operator_drill);

    // A failed store and a drain: both held.
    w.c.on_report(fault(v.leader, v.group, v.member, proto::GroupFaultKind::media_error), w.now);
    BOOST_REQUIRE(w.c.drain(v.leader, w.now).has_value());
    w.commit_all();
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    BOOST_CHECK_GE(w.c.recovery().held, 2U);

    // The operator declares the failed member's server lost: its replica
    // moves now (Requirement 7.2 withholds the controller's own actions).
    BOOST_REQUIRE(w.c.declare_lost(v.member, w.now).has_value());
    w.commit_all();
    w.now += 1s;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    BOOST_REQUIRE(!w.t.proposed.front().retiring.empty());
    for (const auto& r : w.t.proposed.front().retiring) {
        BOOST_CHECK_EQUAL(r.member.server_id, v.member);  // only the lost server's replicas
    }
    // A lost server is out of service: recovery no longer waits for it.
    BOOST_CHECK_EQUAL(w.c.recovery().mode.in_service, 19U);
    w.commit_all();

    // EndRecovery: the drain goes ahead.
    w.c.end_recovery(w.now).value();
    BOOST_CHECK(!w.c.recovering());
    const auto events = w.c.take_recovery_events();
    BOOST_REQUIRE_EQUAL(events.size(), 2U);
    BOOST_CHECK(events[1].exit == raft::recovery_exit::operator_ended);
    // Of the 19 in service only the group's leader reported in the drill.
    BOOST_CHECK_EQUAL(events[1].still_silent.size(), 18U);
    w.report_applied(1);
    w.now += 1s;
    w.c.tick(w.now);
    bool drained = false;
    for (const auto& [key, why] : w.c.last_moves()) {
        drained = drained || why == kc::MoveReason::drain;
    }
    BOOST_CHECK(drained);
}

BOOST_AUTO_TEST_CASE(it_ends_after_thirty_minutes_whatever_reported,
                     *boost::unit_test::timeout(30)) {
    World w;
    w.c.start_recovery(w.now, World::links({}));
    BOOST_REQUIRE(w.c.recovering());
    w.c.on_report(heartbeat(3), w.now);
    w.now += 29min;
    w.c.tick(w.now);
    BOOST_CHECK(w.c.recovering());
    w.now += 1min;
    w.c.tick(w.now);
    BOOST_CHECK(!w.c.recovering());
    const auto events = w.c.take_recovery_events();
    BOOST_REQUIRE_EQUAL(events.size(), 2U);
    BOOST_CHECK(events[1].exit == raft::recovery_exit::timed_out);
    BOOST_CHECK_EQUAL(events[1].still_silent.size(), 19U);
    BOOST_CHECK(std::ranges::find(events[1].still_silent, 3U) == events[1].still_silent.end());
}

BOOST_AUTO_TEST_CASE(the_thresholds_and_duration_are_options, *boost::unit_test::timeout(30)) {
    kc::Options o;
    o.recovery.mass_silence_fraction = 0.5;
    o.recovery.exit_reported_fraction = 0.5;
    o.recovery.max_duration = 5min;
    World w{10, o};
    // 4 of 10 unlinked is not more than half.
    w.c.start_recovery(w.now, World::links({1, 2, 3, 4, 5, 6}));
    BOOST_CHECK(!w.c.recovering());
    World x{10, o};
    x.c.start_recovery(x.now, World::links({1, 2, 3, 4}));
    BOOST_REQUIRE(x.c.recovering());
    for (std::uint64_t id = 1; id <= 5; ++id) {
        x.c.on_report(heartbeat(id), x.now);
    }
    BOOST_CHECK(!x.c.recovering());
    World y{10, o};
    y.c.start_recovery(y.now, World::links({}));
    y.now += 5min;
    y.c.tick(y.now);
    BOOST_CHECK(!y.c.recovering());
}

// ---- hosted on the volume group's leader ------------------------------------

namespace {

struct Group {
    kythira::record_view view;
    bool fail_next{false};

    auto commit() -> kythira::record_commit {
        return [this](const kythira::record_batch& b) -> std::optional<kythira::record_status> {
            if (fail_next) {
                fail_next = false;
                return std::nullopt;
            }
            return kythira::apply_record_batch(view, b);
        };
    }
    auto read() -> kythira::record_read {
        return [this]() -> std::optional<kythira::record_view> { return view; };
    }
};

struct Leader {
    FakeTransport sink;
    kc::Time now{1000};
    std::vector<kc::RecoveryEvent> events;
    kc::HostedController host;

    explicit Leader(Group& g, std::function<bool(std::uint64_t)> linked = {})
        : host{sink, g.commit(), g.read(), [this] { return now; }} {
        host.set_links(std::move(linked));
        host.set_recovery_events([this](const kc::RecoveryEvent& e) { events.push_back(e); });
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_hosted_leader_starts_it_from_the_links_and_keeps_it_over_a_rebuild,
                     *boost::unit_test::timeout(30)) {
    Group g;
    {
        // Before the outage: 20 servers registered, all linked.
        Leader before{g, [](std::uint64_t) { return true; }};
        BOOST_REQUIRE(before.host.take_leadership(before.now));
        for (std::uint64_t id = 1; id <= 20; ++id) {
            BOOST_REQUIRE(before.host.add_server(storage_server(id), before.now).has_value());
        }
        BOOST_CHECK(!before.host.controller()->recovering());
        BOOST_CHECK(before.events.empty());
    }

    // After it: a new leader sees two servers linked.
    Leader after{g, [](std::uint64_t id) { return id <= 2; }};
    BOOST_REQUIRE(after.host.take_leadership(after.now));
    BOOST_REQUIRE(after.host.controller()->recovering());
    BOOST_REQUIRE_EQUAL(after.events.size(), 1U);
    BOOST_CHECK(after.events[0].entered);
    BOOST_CHECK_EQUAL(after.host.controller()->recovery().mode.in_service, 20U);

    // A report counts; a commit that fails rebuilds the controller, and
    // recovery mode with what reported carries over.
    after.host.on_report(heartbeat(1), after.now);
    BOOST_CHECK_EQUAL(after.host.controller()->recovery().mode.reported, 1U);
    g.fail_next = true;
    const auto failed = after.host.add_server(storage_server(21), after.now);
    BOOST_CHECK(!failed.has_value());
    BOOST_REQUIRE(after.host.leading());
    BOOST_CHECK(after.host.controller()->recovering());
    BOOST_CHECK_EQUAL(after.host.controller()->recovery().mode.reported, 1U);
    BOOST_CHECK_EQUAL(after.host.controller()->recovery().entries, 1U);

    // EndRecovery through the host, committed like any call.
    BOOST_REQUIRE(
        after.host.call(after.now, [&](kc::Controller& c) { return c.end_recovery(after.now); })
            .has_value());
    BOOST_CHECK(!after.host.controller()->recovering());
    BOOST_REQUIRE_EQUAL(after.events.size(), 2U);
    BOOST_CHECK(after.events[1].exit == raft::recovery_exit::operator_ended);
    BOOST_CHECK_EQUAL(after.events[1].still_silent.size(), 19U);

    // Stepping down forgets it; taking leadership again judges afresh.
    after.host.step_down();
    BOOST_REQUIRE(after.host.take_leadership(after.now));
    BOOST_CHECK(after.host.controller()->recovering());
    BOOST_CHECK_EQUAL(after.events.size(), 3U);

    // A leader without link evidence never enters.
    Leader blind{g};
    BOOST_REQUIRE(blind.host.take_leadership(blind.now));
    BOOST_CHECK(!blind.host.controller()->recovering());
    BOOST_CHECK(blind.events.empty());
}
