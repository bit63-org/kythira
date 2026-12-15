// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_controller's volume state machine (task 11; Requirements 6.1, 6.5,
// 6.7 and 18): decisions before acting, layouts and epochs, attachments,
// generations and fencing, keys, growth, deletion and lineage erasure,
// export and restore.

#define BOOST_TEST_MODULE khold_controller_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/controller.hpp>

#include <algorithm>
#include <cstdint>
#include <deque>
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
};

struct World {
    FakeTransport t;
    kc::Inventory inv;
    kc::Controller c{t, inv};
    kc::Time now{0};

    World() {
        for (std::uint64_t id = 1; id <= 6; ++id) {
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
    BOOST_CHECK(std::ranges::any_of(w.t.layouts, [](const auto& l) { return l.server_id == 99; }));
    BOOST_CHECK(w.c.key_allowed(99, 1, 10, 1));
    BOOST_CHECK(!w.c.key_allowed(98, 1, 10, 1));
    // Not attached until every group reports the epoch.
    BOOST_CHECK(!w.c.attached(1, 10));
    w.report_applied(1);
    BOOST_CHECK(w.c.attached(1, 10));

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
