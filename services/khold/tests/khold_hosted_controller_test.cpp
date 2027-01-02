// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 21 (Requirements 18.1-18.3): khold_controller hosted on a volume
// group's leader over committed records, as the EC2 module runs it.
// Decisions commit before anything leaves the leader; a failed or stale
// commit drops what was sent and rebuilds from the group; a new leader
// rebuilds the servers and volumes and resends layouts; the EC2 module's
// backend calls map onto the controller (blocks, classes, QoS, refusals)
// and a volume serves without any lease once its groups report leaders.
// Also: the records round-trip, a report arriving as bytes, and the EC2
// module's snapshot calls (ec2-compatible-api task 12): snapshots, restores,
// copies and deletes through the backend concept.

#define BOOST_TEST_MODULE khold_hosted_controller_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/controller_records.hpp>
#include <kythira/khold/controller/hosted_controller.hpp>

#include <raft/block_volume_backend.hpp>
#include <raft/committed_records.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <vector>

namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
using namespace std::chrono_literals;
using kythira::block_volume_refusal;

namespace {

constexpr std::uint64_t gib = std::uint64_t{1} << 30U;
constexpr std::uint64_t ebs_gib = gib / 512;  // EBS blocks per GiB

// The volume group's khold space: every replica applies batches by the
// shared rule; the leader's commit can be made to fail once.
struct Group {
    kythira::record_view view;
    bool fail_next{false};
    std::size_t batches{0};

    auto commit() -> kythira::record_commit {
        return [this](const kythira::record_batch& b) -> std::optional<kythira::record_status> {
            if (fail_next) {
                fail_next = false;
                return std::nullopt;  // lost leadership mid-proposal, say
            }
            ++batches;
            return kythira::apply_record_batch(view, b);
        };
    }
    auto read() -> kythira::record_read {
        return [this]() -> std::optional<kythira::record_view> { return view; };
    }
};

struct Sink final : kc::Transport {
    std::vector<proto::VolumeLayout> layouts;
    std::vector<kc::KeyGrant> keys;
    std::vector<std::uint64_t> destroyed;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> deleted;
    auto propose(const kc::Decision&) -> void override {
        BOOST_FAIL("the host commits decisions; none reach the sink");
    }
    auto send_layout(const proto::VolumeLayout& l) -> void override { layouts.push_back(l); }
    auto send_volume_deleted(std::uint64_t s, std::uint64_t v) -> void override {
        deleted.emplace_back(s, v);
    }
    auto send_volume_key(const kc::KeyGrant& g) -> void override { keys.push_back(g); }
    auto destroy_lineage_key(std::uint64_t l) -> void override { destroyed.push_back(l); }
    std::vector<proto::VolumeOp> ops;
    std::vector<kc::AssembleRequest> assembles;
    auto send_volume_op(const proto::VolumeOp& op) -> void override { ops.push_back(op); }
    auto assemble_manifest(const kc::AssembleRequest& r) -> void override {
        assembles.push_back(r);
    }
    std::vector<kc::SweepRequest> sweeps;
    auto sweep_lineage(const kc::SweepRequest& r) -> void override { sweeps.push_back(r); }
};

auto server(std::uint64_t id) -> kc::StorageServer {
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

struct Leader {
    Sink sink;
    kc::Time now{1000};
    std::uint64_t seq{0};
    kc::HostedController host;

    explicit Leader(Group& g) : host{sink, g.commit(), g.read(), [this] { return now; }} {}

    auto register_servers(std::uint64_t n) -> void {
        for (std::uint64_t id = 1; id <= n; ++id) {
            BOOST_REQUIRE(host.add_server(server(id), now).has_value());
        }
    }

    // Every member of every group reports the current epoch; the group's
    // first data member leads.
    auto report_all(std::uint64_t volume, std::uint32_t unhydrated = 0) -> void {
        const auto* rec = host.controller()->volume(volume);
        BOOST_REQUIRE(rec != nullptr);
        for (const auto& g : rec->layout.groups) {
            bool first = true;
            for (const auto& m : g.members) {
                proto::Report r;
                r.server_id = m.server_id;
                r.report_seq = ++seq;
                proto::GroupStatus s;
                const bool lead = first && m.kind == proto::MemberKind::data;
                first = first && !lead;
                s.entries.push_back({.volume_id = volume,
                                     .group_id = g.group_id,
                                     .epoch = rec->layout.epoch,
                                     .kind = static_cast<std::uint8_t>(m.kind),
                                     .state = lead ? proto::GroupMemberState::leader
                                                   : proto::GroupMemberState::follower,
                                     .unhydrated_chunks = unhydrated});
                r.body = s;
                auto bytes = proto::encode_report(r);
                BOOST_REQUIRE(bytes.has_value());
                host.on_report(*bytes, now);  // as the fleet layer hands it over
            }
        }
    }
};

auto gp3(std::uint64_t id, std::uint64_t size_gib = 10) -> kythira::block_volume_spec {
    return {._id = id,
            ._lineage = id + 1000,
            ._capacity_blocks = size_gib * ebs_gib,
            ._provisioned = false,
            ._iops = 3000,
            ._mib_per_s = 125,
            ._multi_attach = false};
}

}  // namespace

BOOST_AUTO_TEST_CASE(nothing_is_served_without_leading, *boost::unit_test::timeout(30)) {
    Group g;
    Leader l{g};
    BOOST_TEST(!l.host.leading());
    BOOST_TEST((l.host.create(gp3(1)) == block_volume_refusal::unavailable));
    BOOST_TEST((l.host.modify(gp3(1)) == block_volume_refusal::unavailable));
    BOOST_TEST(!l.host.condition(1).has_value());
    BOOST_TEST(!l.host.add_server(server(1), l.now).has_value());
    BOOST_TEST(g.batches == 0U);
}

BOOST_AUTO_TEST_CASE(a_volume_leaves_the_leader_only_once_committed,
                     *boost::unit_test::timeout(30)) {
    Group g;
    Leader l{g};
    BOOST_REQUIRE(l.host.take_leadership(l.now));
    // No servers yet: placement refuses, and nothing is committed.
    BOOST_TEST((l.host.create(gp3(1)) == block_volume_refusal::no_placement));
    BOOST_TEST(g.batches == 0U);

    l.register_servers(6);
    BOOST_TEST(g.view._records.size() == 6U);  // h/ records
    const auto before = g.batches;

    // The commit fails: nothing goes out, the controller forgets it.
    g.fail_next = true;
    BOOST_TEST((l.host.create(gp3(1)) == block_volume_refusal::unavailable));
    BOOST_TEST(l.sink.layouts.empty());
    BOOST_TEST(l.sink.keys.empty());
    BOOST_TEST(l.host.leading());  // rebuilt from the group
    BOOST_TEST(!l.host.condition(1).has_value());
    BOOST_TEST(g.batches == before);

    BOOST_TEST((l.host.create(gp3(1)) == block_volume_refusal::none));
    BOOST_TEST(g.batches == before + 1);  // the layout decision, one batch
    BOOST_TEST(g.view._records.contains("v/0000000000000001"));
    BOOST_TEST(!l.sink.layouts.empty());  // published once committed
    // A retry of the same create answers from what committed.
    BOOST_TEST((l.host.create(gp3(1)) == block_volume_refusal::none));
    auto other = gp3(1);
    other._lineage = 7;
    BOOST_TEST((l.host.create(other) == block_volume_refusal::other));

    // EC2 sees 512-byte blocks, khold stores 4096-byte ones.
    const auto* rec = l.host.controller()->volume(1);
    BOOST_REQUIRE(rec != nullptr);
    BOOST_TEST(rec->layout.capacity_blocks == 10 * gib / 4096);
    BOOST_TEST(rec->layout.qos.iops == 3000U);
    BOOST_TEST(rec->layout.qos.mib_per_s == 125U);

    // Creating until every member reports; serving with no lease once
    // each group has a leader.
    auto c = l.host.condition(1);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->_capacity_blocks == 10 * ebs_gib);
    BOOST_TEST(c->_reported == 0U);
    BOOST_TEST(!c->_serving);
    BOOST_TEST(c->_replicas == 2U);
    const auto reports_before = g.batches;
    l.report_all(1);
    BOOST_TEST(g.batches == reports_before);  // reports commit nothing
    c = l.host.condition(1);
    BOOST_TEST(c->_reported == c->_members);
    BOOST_TEST(c->_serving);
    BOOST_TEST(c->_in_sync == 2U);
    BOOST_TEST(c->_attachments == 0U);
    BOOST_TEST(!c->_io_suspended);
    BOOST_TEST((l.host.enable_io(1) == block_volume_refusal::none));
    BOOST_TEST((l.host.enable_io(9) == block_volume_refusal::unknown));
}

BOOST_AUTO_TEST_CASE(a_new_leader_rebuilds_from_the_group, *boost::unit_test::timeout(30)) {
    Group g;
    Leader a{g};
    BOOST_REQUIRE(a.host.take_leadership(a.now));
    a.register_servers(6);
    BOOST_REQUIRE((a.host.create(gp3(1)) == block_volume_refusal::none));
    auto io2 = gp3(2);
    io2._provisioned = true;
    io2._iops = 16'000;
    io2._mib_per_s = 1000;
    BOOST_REQUIRE((a.host.create(io2) == block_volume_refusal::none));

    a.host.step_down();
    Leader b{g};
    b.now = 50'000ms;
    BOOST_REQUIRE(b.host.take_leadership(b.now));
    BOOST_REQUIRE(b.host.controller() != nullptr);
    BOOST_TEST(b.host.controller()->volume(1) != nullptr);
    BOOST_TEST(b.host.controller()->volume(2) != nullptr);
    BOOST_TEST(b.host.inventory()->server(6) != nullptr);
    // The reservations came back with the volumes.
    std::uint64_t reserved = 0;
    for (std::uint64_t id = 1; id <= 6; ++id) {
        reserved += b.host.inventory()->reserved_bytes(id, 0);
    }
    BOOST_TEST(reserved > 0U);
    // Nothing reported applied to the new leader: tick resends every layout.
    b.host.tick(b.now);
    BOOST_TEST(!b.sink.layouts.empty());
    BOOST_TEST(b.host.condition(2)->_replicas == 3U);

    // The new leader's deletes go out once committed.
    BOOST_REQUIRE((b.host.destroy(1) == block_volume_refusal::none));
    BOOST_TEST(!g.view._records.contains("v/0000000000000001"));
    BOOST_TEST(b.sink.deleted.size() > 0U);
}

BOOST_AUTO_TEST_CASE(a_deposed_leaders_batch_is_stale, *boost::unit_test::timeout(30)) {
    Group g;
    Leader a{g};
    Leader b{g};
    BOOST_REQUIRE(a.host.take_leadership(a.now));
    a.register_servers(6);
    // b takes over and commits; a still thinks it leads.
    BOOST_REQUIRE(b.host.take_leadership(b.now));
    BOOST_REQUIRE((b.host.create(gp3(2)) == block_volume_refusal::none));
    a.sink.layouts.clear();
    BOOST_TEST((a.host.create(gp3(1)) == block_volume_refusal::unavailable));
    BOOST_TEST(a.sink.layouts.empty());
    // a rebuilt from the group: it now sees b's volume, not its own.
    BOOST_TEST(a.host.controller()->volume(2) != nullptr);
    BOOST_TEST(a.host.controller()->volume(1) == nullptr);
}

BOOST_AUTO_TEST_CASE(modify_grows_then_sets_qos, *boost::unit_test::timeout(30)) {
    Group g;
    Leader l{g};
    BOOST_REQUIRE(l.host.take_leadership(l.now));
    l.register_servers(6);
    BOOST_REQUIRE((l.host.create(gp3(1)) == block_volume_refusal::none));
    l.report_all(1);

    auto bigger = gp3(1, 20);
    bigger._iops = 6000;
    bigger._mib_per_s = 250;
    // Two committed calls: the grow, then the QoS.
    const auto batches = g.batches;
    BOOST_TEST((l.host.modify(bigger) == block_volume_refusal::none));
    BOOST_TEST(g.batches == batches + 2);
    const auto* rec = l.host.controller()->volume(1);
    BOOST_TEST(rec->layout.capacity_blocks == 20 * gib / 4096);
    BOOST_TEST(rec->layout.qos.iops == 6000U);
    BOOST_TEST(l.host.condition(1)->_capacity_blocks == 20 * ebs_gib);

    l.report_all(1);
    BOOST_TEST((l.host.modify(gp3(1, 10)) == block_volume_refusal::shrink));
    // The replica count is fixed: io2 would be a mirror migration.
    auto io2 = bigger;
    io2._provisioned = true;
    BOOST_TEST((l.host.modify(io2) == block_volume_refusal::other));
    auto multi = bigger;
    multi._multi_attach = true;
    BOOST_TEST((l.host.modify(multi) == block_volume_refusal::other));
    // Not a whole number of khold blocks.
    auto odd = bigger;
    odd._capacity_blocks += 1;
    BOOST_TEST((l.host.modify(odd) == block_volume_refusal::other));
    BOOST_TEST((l.host.modify(gp3(9)) == block_volume_refusal::unknown));
    BOOST_TEST((l.host.destroy(9) == block_volume_refusal::unknown));
}

BOOST_AUTO_TEST_CASE(the_records_round_trip, *boost::unit_test::timeout(30)) {
    Group g;
    Leader l{g};
    BOOST_REQUIRE(l.host.take_leadership(l.now));
    l.register_servers(6);
    BOOST_REQUIRE((l.host.create(gp3(1)) == block_volume_refusal::none));
    BOOST_REQUIRE(l.host.call(l.now, [&](kc::Controller& c) { return c.drain(3, l.now); }));
    BOOST_TEST(g.view._records.contains("d/0000000000000003"));

    auto state = kc::hosted_state_of(g.view._records);
    BOOST_REQUIRE(state.has_value());
    BOOST_TEST(state->servers.size() == 6U);
    BOOST_TEST((state->controller == l.host.controller()->export_state()));
    auto again = kc::hosted_records(*state);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST((*again == g.view._records));

    // A drained server takes nothing new after a re-registration too.
    BOOST_REQUIRE(l.host.add_server(server(3), l.now).has_value());
    BOOST_TEST(!l.host.inventory()->server(3)->accepts);
    // Two servers on one metal host: refused, nothing committed.
    auto twin = server(7);
    twin.host_id = server(1).host_id;
    const auto before = g.batches;
    const auto r = l.host.add_server(twin, l.now);
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().inventory == kc::InventoryError::host_taken));
    BOOST_TEST(g.batches == before);

    // A helm that restarted, or whose standby took over, registers its node
    // again before it has the host's metal record: the host stays, in the
    // inventory and in what is committed, so the next controller leader
    // still keeps a second node off the host.
    auto blank = server(2);
    const auto host = blank.host_id;
    blank.host_id = 0;
    BOOST_REQUIRE(l.host.add_server(blank, l.now).has_value());
    BOOST_TEST(l.host.inventory()->server(2)->host_id == host);
    const auto kept = kc::hosted_state_of(g.view._records);
    BOOST_REQUIRE(kept.has_value());
    BOOST_TEST(std::ranges::any_of(kept->servers, [&](const kc::StorageServer& s) {
        return s.server_id == 2 && s.host_id == host;
    }));
    Leader next{g};
    BOOST_REQUIRE(next.host.take_leadership(next.now));
    BOOST_TEST(next.host.inventory()->server(2)->host_id == host);

    // Unknown prefixes and mismatched keys are corruption.
    auto bad = g.view._records;
    bad.emplace("z/0000000000000001", std::vector<std::byte>{});
    BOOST_TEST((kc::hosted_state_of(bad).error() == kc::RecordError::bad_key));
    bad = g.view._records;
    auto value = bad.at("h/0000000000000001");
    bad.erase("h/0000000000000001");
    bad.emplace("h/0000000000000009", value);
    BOOST_TEST((kc::hosted_state_of(bad).error() == kc::RecordError::bad_key));
    bad = g.view._records;
    bad.at("d/0000000000000003").push_back(std::byte{1});
    BOOST_TEST((kc::hosted_state_of(bad).error() == kc::RecordError::trailing));
    // A corrupt group is not led.
    Group corrupt;
    corrupt.view._records = bad;
    Leader c{corrupt};
    BOOST_TEST(!c.host.take_leadership(c.now));
    BOOST_TEST(!c.host.leading());
}

// Task 27f: a snapshot's ops leave only once the decision behind them is
// committed (the cut ID before its prepare), outcomes arrive as reports,
// and its records survive a new leader.
BOOST_AUTO_TEST_CASE(snapshot_ops_leave_only_once_committed, *boost::unit_test::timeout(30)) {
    Group g;
    Leader l{g};
    BOOST_REQUIRE(l.host.take_leadership(l.now));
    l.register_servers(6);
    BOOST_REQUIRE((l.host.create(gp3(1)) == block_volume_refusal::none));
    l.report_all(1);
    const kc::SnapshotSpec spec{.snapshot_id = 50, .volume_id = 1};
    BOOST_REQUIRE(l.host.call(
        l.now, [&](kc::Controller& c) { return c.create_snapshots({&spec, 1}, l.now); }));
    BOOST_TEST(g.view._records.contains("s/0000000000000032"));

    // The cut's batch fails: no prepare leaves, and the snapshot is still
    // queued on the rebuilt leader.
    g.fail_next = true;
    l.host.tick(l.now);
    BOOST_TEST(l.sink.ops.empty());
    BOOST_REQUIRE(l.host.leading());
    BOOST_TEST((l.host.controller()->snapshot(50)->state == kc::SnapshotState::queued));
    l.report_all(1);
    l.host.tick(l.now);
    BOOST_TEST((l.host.controller()->snapshot(50)->state == kc::SnapshotState::cutting));
    BOOST_TEST(g.view._records.contains("n/0000000000000000"));
    BOOST_REQUIRE(!l.sink.ops.empty());
    const auto answer = [&](std::uint64_t detail) {
        auto ops = std::move(l.sink.ops);
        l.sink.ops.clear();
        for (const auto& op : ops) {
            proto::Report r;
            r.server_id = op.server_id;
            r.report_seq = ++l.seq;
            r.body = proto::OpOutcome{.volume_id = op.volume_id,
                                      .op_id = op.op_id,
                                      .epoch = op.epoch,
                                      .detail = detail,
                                      .kind = proto::volume_op_kind(op.args),
                                      .status = proto::OpStatus::ok,
                                      .slot = 0};
            auto bytes = proto::encode_report(r);
            BOOST_REQUIRE(bytes.has_value());
            l.host.on_report(*bytes, l.now);
        }
    };
    // Every group answers (each op covers all of them here: a superset is
    // as good), the commit goes out, then the upload.
    answer(~std::uint64_t{0});
    answer(~std::uint64_t{0});
    BOOST_TEST((l.host.controller()->snapshot(50)->state == kc::SnapshotState::uploading));
    BOOST_TEST(g.view._records.contains("o/00000000000003e9"));
    l.host.tick(l.now);
    answer(~std::uint64_t{0});
    BOOST_REQUIRE(l.sink.assembles.size() == 1U);
    proto::ManifestName name{};
    name.fill(std::byte{9});
    const auto cut = l.sink.assembles.front().cut_id;
    BOOST_REQUIRE(l.host.call(l.now, [&](kc::Controller& c) {
        c.manifest_assembled(50, cut, name, l.now);
        return std::expected<void, kc::Error>{};
    }));
    BOOST_TEST((l.host.controller()->snapshot(50)->state == kc::SnapshotState::completed));
    BOOST_TEST(g.view._records.contains("f/0000000000000001"));

    // The records round trip, and a new leader has the snapshot.
    auto state = kc::hosted_state_of(g.view._records);
    BOOST_REQUIRE(state.has_value());
    BOOST_TEST((state->controller == l.host.controller()->export_state()));
    auto again = kc::hosted_records(*state);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST((*again == g.view._records));
    Leader next{g};
    BOOST_REQUIRE(next.host.take_leadership(next.now));
    BOOST_TEST((next.host.controller()->snapshot(50)->name == name));

    // A snapshot record that contradicts its state is corruption.
    auto bad = g.view._records;
    auto& value = bad.at("s/0000000000000032");
    value[1 + 8 + 8 + 8 + 8] = std::byte{1};  // completed -> queued, with a cut and a name
    BOOST_TEST((kc::hosted_state_of(bad).error() == kc::RecordError::bad_value));
}

namespace {

// Answers every volume op the sink holds as done.
auto answer_ops(Leader& l) -> void {
    auto ops = std::move(l.sink.ops);
    l.sink.ops.clear();
    for (const auto& op : ops) {
        proto::Report r;
        r.server_id = op.server_id;
        r.report_seq = ++l.seq;
        r.body = proto::OpOutcome{.volume_id = op.volume_id,
                                  .op_id = op.op_id,
                                  .epoch = op.epoch,
                                  .detail = ~std::uint64_t{0},
                                  .kind = proto::volume_op_kind(op.args),
                                  .status = proto::OpStatus::ok,
                                  .slot = 0};
        auto bytes = proto::encode_report(r);
        BOOST_REQUIRE(bytes.has_value());
        l.host.on_report(*bytes, l.now);
    }
}

// Cuts, uploads and stores the snapshot `id` of a volume whose groups
// reported.
auto complete_snapshot(Leader& l, std::uint64_t id, std::byte fill) -> void {
    l.host.tick(l.now);
    answer_ops(l);  // prepare
    answer_ops(l);  // commit
    l.host.tick(l.now);
    answer_ops(l);  // upload
    BOOST_REQUIRE(!l.sink.assembles.empty());
    const auto a = l.sink.assembles.back();
    l.sink.assembles.clear();
    BOOST_REQUIRE(a.snapshot_id == id);
    proto::ManifestName name{};
    name.fill(fill);
    BOOST_REQUIRE(l.host.call(l.now, [&](kc::Controller& c) {
        c.manifest_assembled(id, a.cut_id, name, l.now);
        return std::expected<void, kc::Error>{};
    }));
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_ec2_snapshot_calls_map_onto_the_controller,
                     *boost::unit_test::timeout(30)) {
    using kythira::block_snapshot_state;
    Group g;
    Leader l{g};
    const kythira::block_snapshot_spec one{._id = 50, ._volume = 1};
    BOOST_TEST((l.host.create_snapshots({&one, 1}) == block_volume_refusal::unavailable));
    BOOST_TEST(!l.host.snapshot_condition(50).has_value());
    BOOST_REQUIRE(l.host.take_leadership(l.now));
    l.register_servers(6);
    BOOST_REQUIRE((l.host.create(gp3(1)) == block_volume_refusal::none));
    l.report_all(1);

    // Refusals: an unknown volume, two snapshots of one volume.
    const kythira::block_snapshot_spec stray{._id = 51, ._volume = 9};
    BOOST_TEST((l.host.create_snapshots({&stray, 1}) == block_volume_refusal::unknown));
    const std::vector<kythira::block_snapshot_spec> twice{{._id = 52, ._volume = 1},
                                                          {._id = 53, ._volume = 1}};
    BOOST_TEST((l.host.create_snapshots(twice) == block_volume_refusal::other));

    BOOST_REQUIRE((l.host.create_snapshots({&one, 1}) == block_volume_refusal::none));
    BOOST_TEST((l.host.create_snapshots({&one, 1}) == block_volume_refusal::none));  // a retry
    const kythira::block_snapshot_spec other_volume{._id = 50, ._volume = 2};
    BOOST_TEST((l.host.create_snapshots({&other_volume, 1}) == block_volume_refusal::other));
    auto c = l.host.snapshot_condition(50);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST((c->_state == block_snapshot_state::pending));
    BOOST_TEST(c->_volume == 1U);
    BOOST_TEST(c->_lineage == 1001U);

    // Not deletable while its cut is under way.
    l.host.tick(l.now);
    BOOST_TEST((l.host.delete_snapshot(50) == block_volume_refusal::snapshot_busy));
    answer_ops(l);
    answer_ops(l);
    l.host.tick(l.now);
    answer_ops(l);
    BOOST_REQUIRE(l.sink.assembles.size() == 1U);
    proto::ManifestName name{};
    name.fill(std::byte{7});
    const auto cut = l.sink.assembles.front().cut_id;
    l.sink.assembles.clear();
    BOOST_REQUIRE(l.host.call(l.now, [&](kc::Controller& ctl) {
        ctl.manifest_assembled(50, cut, name, l.now);
        return std::expected<void, kc::Error>{};
    }));
    c = l.host.snapshot_condition(50);
    BOOST_TEST((c->_state == block_snapshot_state::completed));

    // A restore joins the lineage and hydrates; its source snapshot is
    // busy until it is whole.
    auto restored = gp3(2, 20);
    restored._lineage = 1001;
    restored._source = kythira::block_volume_source{
        ._kind = kythira::block_volume_source::kind::snapshot, ._id = 50};
    auto missing = restored;
    missing._id = 3;
    missing._source->_id = 77;
    BOOST_TEST((l.host.create(missing) == block_volume_refusal::unknown_snapshot));
    BOOST_REQUIRE((l.host.create(restored) == block_volume_refusal::none));
    const auto* rec = l.host.controller()->volume(2);
    BOOST_REQUIRE(rec != nullptr);
    BOOST_REQUIRE(rec->layout.source.has_value());
    BOOST_TEST((rec->layout.source->manifest_name == name));
    BOOST_TEST((rec->layout.source->kind == proto::LayoutSourceKind::snapshot));
    l.report_all(2, 5);  // five chunks still to copy
    BOOST_TEST(l.host.condition(2)->_hydrating);
    BOOST_TEST((l.host.delete_snapshot(50) == block_volume_refusal::snapshot_busy));
    // The restored volume takes a snapshot of its own while it hydrates
    // (the upload fills the chunks still to copy from the source).
    const kythira::block_snapshot_spec of_restore{._id = 54, ._volume = 2};
    BOOST_REQUIRE((l.host.create_snapshots({&of_restore, 1}) == block_volume_refusal::none));
    complete_snapshot(l, 54, std::byte{9});
    BOOST_TEST((l.host.snapshot_condition(54)->_state == block_snapshot_state::completed));

    // A copy is a clone cut on its source until the cut is taken.
    auto copy = gp3(4);
    copy._lineage = 1001;
    copy._source =
        kythira::block_volume_source{._kind = kythira::block_volume_source::kind::copy, ._id = 1};
    BOOST_REQUIRE((l.host.create(copy) == block_volume_refusal::none));
    BOOST_TEST((l.host.create(copy) == block_volume_refusal::none));  // a retry
    auto cc = l.host.condition(4);
    BOOST_REQUIRE(cc.has_value());
    BOOST_TEST(cc->_creating);
    BOOST_TEST(cc->_hydrating);
    BOOST_TEST(cc->_capacity_blocks == 10 * ebs_gib);
    BOOST_TEST(!l.host.snapshot_condition(kc::clone_record_id(4)).has_value());
    auto wrong = gp3(5, 20);
    wrong._lineage = 1001;
    wrong._source = copy._source;  // another size than its source
    BOOST_TEST((l.host.create(wrong) == block_volume_refusal::other));

    // Deleting a snapshot nothing reads: deleting until swept, then gone.
    const kythira::block_snapshot_spec second{._id = 60, ._volume = 1};
    l.host.tick(l.now);  // let the clone cut go first
    answer_ops(l);
    answer_ops(l);
    BOOST_REQUIRE((l.host.create_snapshots({&second, 1}) == block_volume_refusal::none));
    complete_snapshot(l, 60, std::byte{8});
    BOOST_REQUIRE((l.host.snapshot_condition(60)->_state == block_snapshot_state::completed));
    BOOST_REQUIRE((l.host.delete_snapshot(60) == block_volume_refusal::none));
    BOOST_TEST((l.host.snapshot_condition(60)->_state == block_snapshot_state::deleting));
    BOOST_TEST((l.host.delete_snapshot(60) == block_volume_refusal::none));  // still sweeping
    for (int i = 0; i < 3 && l.sink.sweeps.empty(); ++i) {
        l.now += 60s;
        l.host.tick(l.now);
    }
    BOOST_REQUIRE(!l.sink.sweeps.empty());
    const auto lineage = l.sink.sweeps.back().lineage_id;
    BOOST_REQUIRE(l.host.call(l.now, [&](kc::Controller& ctl) {
        ctl.lineage_swept(lineage, true, l.now);
        return std::expected<void, kc::Error>{};
    }));
    BOOST_TEST(!l.host.snapshot_condition(60).has_value());
    BOOST_TEST((l.host.delete_snapshot(60) == block_volume_refusal::unknown_snapshot));
    BOOST_TEST((l.host.delete_snapshot(99) == block_volume_refusal::unknown_snapshot));
}

BOOST_AUTO_TEST_CASE(an_image_source_names_its_manifest, *boost::unit_test::timeout(30)) {
    Group g;
    Leader l{g};
    BOOST_REQUIRE(l.host.take_leadership(l.now));
    l.register_servers(6);
    auto v = gp3(7, 8);
    kythira::block_volume_source src{._kind = kythira::block_volume_source::kind::image,
                                     ._store = 4,
                                     ._chunk_shift = 20,
                                     ._fast = false,
                                     ._hydrate_mib_per_s = 200};
    src._manifest[0] = std::byte{0xab};
    v._source = src;
    BOOST_REQUIRE((l.host.create(v) == block_volume_refusal::none));
    const auto* rec = l.host.controller()->volume(7);
    BOOST_REQUIRE(rec != nullptr);
    const auto& s = *rec->layout.source;
    BOOST_TEST((s.kind == proto::LayoutSourceKind::image));
    BOOST_TEST(s.store_id == 4U);
    BOOST_TEST(s.chunk_shift == 20U);
    BOOST_TEST((s.manifest_name == src._manifest));
    BOOST_TEST((s.flags & proto::source_flags::foreign_key) != 0);
    l.report_all(7, 3);
    BOOST_TEST(l.host.condition(7)->_hydrating);
    BOOST_TEST(!l.host.condition(7)->_creating);  // attachable while it hydrates
    // A fast restore needs the volume's own lineage: an image has none.
    auto fast = v;
    fast._id = 8;
    fast._source->_fast = true;
    BOOST_TEST((l.host.create(fast) == block_volume_refusal::other));

    const auto m = kc::HostedController::source_of(src);
    BOOST_TEST((m.kind == kc::VolumeSource::Kind::image));
    BOOST_TEST(m.hydrate_mib_per_s == 200U);
}
