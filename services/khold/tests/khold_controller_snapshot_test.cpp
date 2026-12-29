// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_controller's snapshots (task 27f; design "Phase 2: snapshots",
// Requirements 11.1, 11.2, 11.8, 11.9): records committed before any op
// goes out, the cut's prepare and commit across every group of every
// volume of a set, aborts and retries with a new cut, uploads resent to
// the current leaders after a partial failure, the manifest assembled by
// the host, failure after the last attempt, one cut per volume, deletion
// through lineage sweeps that wait for uploads, lineage erasure only once
// nothing of it is left, and a controller rebuilt mid-cut and mid-upload.

#define BOOST_TEST_MODULE khold_controller_snapshot_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/controller.hpp>

#include <algorithm>
#include <bit>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <vector>

namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
using namespace std::chrono_literals;
using kc::Error;
using kc::SnapshotState;
using Kind = proto::VolumeOpKind;

namespace {

constexpr std::uint64_t gib = std::uint64_t{1} << 30U;

struct FakeTransport final : kc::Transport {
    std::deque<kc::Decision> proposed;
    std::vector<proto::VolumeOp> ops;
    std::vector<kc::AssembleRequest> assembles;
    std::vector<kc::SweepRequest> sweeps;
    std::vector<std::uint64_t> destroyed;

    auto propose(const kc::Decision& d) -> void override { proposed.push_back(d); }
    auto send_layout(const proto::VolumeLayout&) -> void override {}
    auto send_volume_deleted(std::uint64_t, std::uint64_t) -> void override {}
    auto send_volume_key(const kc::KeyGrant&) -> void override {}
    auto destroy_lineage_key(std::uint64_t l) -> void override { destroyed.push_back(l); }
    auto send_volume_op(const proto::VolumeOp& op) -> void override { ops.push_back(op); }
    auto assemble_manifest(const kc::AssembleRequest& r) -> void override {
        assembles.push_back(r);
    }
    auto sweep_lineage(const kc::SweepRequest& r) -> void override { sweeps.push_back(r); }

    // The ops of one kind sent since the last take, oldest first.
    auto take(Kind kind) -> std::vector<proto::VolumeOp> {
        std::vector<proto::VolumeOp> out;
        std::erase_if(ops, [&](const proto::VolumeOp& op) {
            if (proto::volume_op_kind(op.args) != kind) {
                return false;
            }
            out.push_back(op);
            return true;
        });
        return out;
    }
};

auto name_of(std::uint8_t b) -> proto::ManifestName {
    proto::ManifestName n{};
    n.fill(std::byte{b});
    return n;
}

struct World {
    FakeTransport t;
    kc::Inventory inv;
    kc::Controller c;
    kc::Time now{0};
    // Per group ID: (leader, term) as the status reports say.
    std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> leaders;

    explicit World(kc::Options options = {}) : c{t, inv, options} {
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

    auto commit_all() -> void {
        while (!t.proposed.empty()) {
            auto d = t.proposed.front();
            t.proposed.pop_front();
            c.committed(d, now);
        }
    }

    // A volume whose groups each report their first data member leading.
    auto volume(std::uint64_t id, std::uint64_t lineage) -> const kc::VolumeRecord& {
        BOOST_REQUIRE(
            c.create_volume(
                 {.volume_id = id, .lineage_id = lineage, .capacity_blocks = 10 * gib / 4096}, now)
                .has_value());
        commit_all();
        const auto* rec = c.volume(id);
        BOOST_REQUIRE(rec != nullptr);
        for (const auto& g : rec->layout.groups) {
            leaders[g.group_id] = {g.members.front().server_id, 1};
        }
        report(id);
        return *rec;
    }

    // Every member of every group of `volume` reports; the leaders as such.
    auto report(std::uint64_t volume) -> void {
        const auto* rec = c.volume(volume);
        BOOST_REQUIRE(rec != nullptr);
        for (const auto& g : rec->layout.groups) {
            for (const auto& m : g.members) {
                const auto [leader, term] = leaders[g.group_id];
                proto::Report r;
                r.server_id = m.server_id;
                proto::GroupStatus s;
                s.entries.push_back({.volume_id = volume,
                                     .group_id = g.group_id,
                                     .epoch = rec->layout.epoch,
                                     .term = term,
                                     .state = m.server_id == leader
                                                  ? proto::GroupMemberState::leader
                                                  : proto::GroupMemberState::follower});
                r.body = s;
                c.on_report(r, now);
            }
        }
    }

    // `server`'s outcome for `op`: ok over `detail` groups, or `status`.
    auto answer(const proto::VolumeOp& op, std::uint64_t detail,
                proto::OpStatus status = proto::OpStatus::ok) -> void {
        proto::Report r;
        r.server_id = op.server_id;
        r.body = proto::OpOutcome{.volume_id = op.volume_id,
                                  .op_id = op.op_id,
                                  .epoch = op.epoch,
                                  .detail = detail,
                                  .kind = proto::volume_op_kind(op.args),
                                  .status = status,
                                  .slot = 0};
        c.on_report(r, now);
    }

    // The groups (by index bit) of `volume` that `server` leads.
    auto led(std::uint64_t volume, std::uint64_t server) -> std::uint64_t {
        const auto* rec = c.volume(volume);
        std::uint64_t mask = 0;
        for (std::size_t g = 0; g < rec->layout.groups.size(); ++g) {
            if (leaders[rec->layout.groups[g].group_id].first == server) {
                mask |= std::uint64_t{1} << g;
            }
        }
        return mask;
    }

    // Answers every op of `kind` ok for the groups its server leads.
    auto answer_all(Kind kind) -> std::size_t {
        const auto ops = t.take(kind);
        for (const auto& op : ops) {
            answer(op, led(op.volume_id, op.server_id));
        }
        return ops.size();
    }

    // Tick, commit, prepare, commit: the set is uploading.
    auto cut() -> void {
        c.tick(now);
        commit_all();
        BOOST_REQUIRE_GT(answer_all(Kind::snapshot_prepare), 0U);
        BOOST_REQUIRE_GT(answer_all(Kind::snapshot_commit), 0U);
        commit_all();
    }

    auto state(std::uint64_t id) -> SnapshotState {
        const auto* s = c.snapshot(id);
        BOOST_REQUIRE(s != nullptr);
        return s->state;
    }
};

auto cut_of(const proto::VolumeOp& op) -> std::uint64_t {
    return std::visit(
        [](const auto& a) -> std::uint64_t {
            if constexpr (requires { a.cut_id; }) {
                return a.cut_id;
            } else {
                return 0;
            }
        },
        op.args);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_snapshot_is_cut_uploaded_and_assembled, *boost::unit_test::timeout(30)) {
    World w;
    const auto& vol = w.volume(1, 100);
    const auto width = vol.layout.groups.size();
    BOOST_REQUIRE_GE(width, 2U);
    const kc::SnapshotSpec spec{.snapshot_id = 50, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&spec, 1}, w.now).has_value());
    BOOST_CHECK(w.c.create_snapshots({&spec, 1}, w.now).error() == Error::duplicate_snapshot);
    w.commit_all();
    BOOST_CHECK(w.state(50) == SnapshotState::queued);

    // The cut ID is committed before any op goes out.
    w.c.tick(w.now);
    BOOST_CHECK(w.t.ops.empty());
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    w.commit_all();
    BOOST_CHECK(w.state(50) == SnapshotState::cutting);
    const auto cut = w.c.snapshot(50)->cut_id;
    BOOST_CHECK_GT(cut, 0U);
    auto prepares = w.t.take(Kind::snapshot_prepare);
    BOOST_REQUIRE(!prepares.empty());
    std::uint64_t covered = 0;
    for (const auto& op : prepares) {
        const auto& p = std::get<proto::SnapshotPrepare>(op.args);
        BOOST_CHECK_EQUAL(p.cut_id, cut);
        BOOST_CHECK_EQUAL(p.timeout_ms, 100U);  // Requirement 11.9
        BOOST_CHECK_EQUAL(op.epoch, vol.layout.epoch);
        BOOST_CHECK_EQUAL(op.op_id >> 16U, cut);
        covered |= w.led(1, op.server_id);
    }
    BOOST_CHECK_EQUAL(covered, (std::uint64_t{1} << width) - 1);

    // Commit only once every group prepared.
    for (std::size_t i = 0; i + 1 < prepares.size(); ++i) {
        w.answer(prepares[i], w.led(1, prepares[i].server_id));
    }
    BOOST_CHECK(w.t.take(Kind::snapshot_commit).empty());
    w.answer(prepares.back(), w.led(1, prepares.back().server_id));
    auto commits = w.t.take(Kind::snapshot_commit);
    BOOST_CHECK_EQUAL(commits.size(), prepares.size());
    for (const auto& op : commits) {
        w.answer(op, w.led(1, op.server_id));
    }
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    w.commit_all();
    const auto* s = w.c.snapshot(50);
    BOOST_CHECK(s->state == SnapshotState::uploading);
    BOOST_CHECK_EQUAL(s->geometry.width, width);
    BOOST_CHECK_EQUAL(s->geometry.chunk_shift,  // min(1 MiB, SU)
                      std::min(20, std::countr_zero(vol.layout.stripe_unit)));
    BOOST_CHECK(s->parent == proto::ManifestName{});
    // A snapshot underway holds the volume's size and existence.
    BOOST_CHECK(w.c.resize(1, 20 * gib / 4096, w.now).error() == Error::snapshotting);
    BOOST_CHECK(w.c.delete_volume(1, w.now).error() == Error::snapshotting);
    BOOST_CHECK(w.c.delete_snapshot(50, w.now).error() == Error::snapshotting);

    w.c.tick(w.now);
    auto uploads = w.t.take(Kind::snapshot_upload);
    BOOST_REQUIRE(!uploads.empty());
    for (const auto& op : uploads) {
        const auto& u = std::get<proto::SnapshotUpload>(op.args);
        BOOST_CHECK_EQUAL(u.cut_id, cut);
        BOOST_CHECK_EQUAL(u.store_id, 1U);
        w.answer(op, w.led(1, op.server_id));
    }
    BOOST_REQUIRE_EQUAL(w.t.assembles.size(), 1U);
    const auto req = w.t.assembles.front();
    BOOST_CHECK_EQUAL(req.snapshot_id, 50U);
    BOOST_CHECK_EQUAL(req.volume_id, 1U);
    BOOST_CHECK_EQUAL(req.lineage_id, 100U);
    BOOST_CHECK_EQUAL(req.cut_id, cut);
    BOOST_CHECK(req.geometry == s->geometry);
    w.c.manifest_assembled(50, cut, name_of(7), w.now);
    w.commit_all();
    BOOST_CHECK(w.state(50) == SnapshotState::completed);
    BOOST_CHECK(w.c.snapshot(50)->name == name_of(7));
    BOOST_CHECK(w.c.resize(1, 20 * gib / 4096, w.now).has_value());
    w.commit_all();

    // The next snapshot names it as parent and gets a later cut.
    const kc::SnapshotSpec next{.snapshot_id = 51, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&next, 1}, w.now).has_value());
    w.commit_all();
    w.report(1);
    w.cut();
    BOOST_CHECK(w.state(51) == SnapshotState::uploading);
    BOOST_CHECK_GT(w.c.snapshot(51)->cut_id, cut);
    BOOST_CHECK(w.c.snapshot(51)->parent == name_of(7));
    BOOST_CHECK_EQUAL(w.c.snapshot(51)->geometry.capacity_blocks, 20 * gib / 4096);
}

BOOST_AUTO_TEST_CASE(a_failed_cut_is_aborted_everywhere_and_retried_with_a_new_cut,
                     *boost::unit_test::timeout(30)) {
    World w;
    w.volume(1, 100);
    const kc::SnapshotSpec spec{.snapshot_id = 50, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&spec, 1}, w.now).has_value());
    w.commit_all();
    w.c.tick(w.now);
    w.commit_all();
    const auto first = w.c.snapshot(50)->cut_id;

    // One group refuses (another cut is being prepared there).
    auto prepares = w.t.take(Kind::snapshot_prepare);
    BOOST_REQUIRE(!prepares.empty());
    w.answer(prepares.front(), 0, proto::OpStatus::io_error);
    BOOST_CHECK(w.t.take(Kind::snapshot_commit).empty());
    auto aborts = w.t.take(Kind::snapshot_abort);
    BOOST_REQUIRE(!aborts.empty());
    // Each abort round has its own op IDs; one that does not cover every
    // group is sent again after the back-off.
    w.answer(aborts.front(), 0, proto::OpStatus::stale_epoch);
    for (std::size_t i = 1; i < aborts.size(); ++i) {
        w.answer(aborts[i], w.led(1, aborts[i].server_id));
    }
    BOOST_CHECK(w.state(50) == SnapshotState::cutting);
    w.now += 500ms;
    w.c.tick(w.now);
    BOOST_CHECK(w.t.take(Kind::snapshot_abort).empty());
    w.now += 600ms;
    w.c.tick(w.now);
    auto again = w.t.take(Kind::snapshot_abort);
    BOOST_REQUIRE(!again.empty());
    BOOST_CHECK_NE(again.front().op_id, aborts.front().op_id);
    BOOST_CHECK_EQUAL(cut_of(again.front()), first);
    for (const auto& op : again) {
        w.answer(op, w.led(1, op.server_id));
    }
    w.commit_all();
    BOOST_CHECK(w.state(50) == SnapshotState::queued);
    BOOST_CHECK_EQUAL(w.c.snapshot(50)->cut_id, 0U);

    // After the back-off it is cut again, with a new cut ID.
    w.c.tick(w.now);
    BOOST_CHECK(w.t.proposed.empty());
    w.now += 1100ms;
    w.c.tick(w.now);
    w.commit_all();
    BOOST_CHECK(w.state(50) == SnapshotState::cutting);
    BOOST_CHECK_GT(w.c.snapshot(50)->cut_id, first);

    // A prepare nobody answers in time aborts too.
    BOOST_REQUIRE(!w.t.take(Kind::snapshot_prepare).empty());
    w.now += 150ms;
    w.c.tick(w.now);
    BOOST_CHECK(!w.t.take(Kind::snapshot_abort).empty());
    BOOST_CHECK(w.t.take(Kind::snapshot_commit).empty());
}

BOOST_AUTO_TEST_CASE(a_partial_upload_goes_again_to_the_current_leaders,
                     *boost::unit_test::timeout(30)) {
    World w;
    const auto& vol = w.volume(1, 100);
    const auto width = vol.layout.groups.size();
    const kc::SnapshotSpec spec{.snapshot_id = 50, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&spec, 1}, w.now).has_value());
    w.commit_all();
    w.cut();
    w.c.tick(w.now);
    auto uploads = w.t.take(Kind::snapshot_upload);
    BOOST_REQUIRE_GE(uploads.size(), 1U);

    // Group 0's leader finishes; group 1's moves to another member, which
    // the old leader answers with stale_epoch.
    const auto g1 = vol.layout.groups[1].group_id;
    const auto old = w.leaders[g1].first;
    const auto next = std::ranges::find_if(vol.layout.groups[1].members, [&](const auto& m) {
                          return m.server_id != old && m.kind == proto::MemberKind::data;
                      })->server_id;
    const auto first_ids = [&] {
        std::set<std::uint64_t> ids;
        for (const auto& op : uploads) {
            ids.insert(op.op_id);
        }
        return ids;
    }();
    w.leaders[g1] = {next, 2};
    for (const auto& op : uploads) {
        const auto mask = w.led(1, op.server_id) & 1U;  // group 0 only
        w.answer(op, mask,
                 (w.led(1, op.server_id) & 2U) != 0 || mask == 0 ? proto::OpStatus::stale_epoch
                                                                 : proto::OpStatus::ok);
    }
    // Not every group done: an attempt is spent (committed), and after the
    // back-off the upload goes to the current leaders with new op IDs.
    BOOST_CHECK(w.t.assembles.empty());
    BOOST_REQUIRE_EQUAL(w.t.proposed.size(), 1U);
    w.commit_all();
    BOOST_CHECK_EQUAL(w.c.snapshot(50)->attempts, 1U);
    w.report(1);
    w.now += 1100ms;
    w.c.tick(w.now);
    uploads = w.t.take(Kind::snapshot_upload);
    BOOST_REQUIRE(!uploads.empty());
    BOOST_CHECK(std::ranges::any_of(uploads, [&](const auto& op) { return op.server_id == next; }));
    for (const auto& op : uploads) {
        BOOST_CHECK(!first_ids.contains(op.op_id));
        w.answer(op, w.led(1, op.server_id));
    }
    BOOST_REQUIRE_EQUAL(w.t.assembles.size(), 1U);

    // An assembly that finds a part missing costs an attempt too.
    w.c.manifest_assembled(50, w.c.snapshot(50)->cut_id,
                           std::unexpected(kc::AssembleError::missing_part), w.now);
    w.commit_all();
    BOOST_CHECK_EQUAL(w.c.snapshot(50)->attempts, 2U);
    BOOST_CHECK(w.state(50) == SnapshotState::uploading);
    (void)width;
}

BOOST_AUTO_TEST_CASE(the_last_failed_attempt_aborts_the_cut_and_fails_the_snapshot,
                     *boost::unit_test::timeout(30)) {
    kc::Options o;
    o.max_upload_attempts = 2;
    World w{o};
    w.volume(1, 100);
    const kc::SnapshotSpec spec{.snapshot_id = 50, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&spec, 1}, w.now).has_value());
    w.commit_all();
    w.cut();
    for (int attempt = 0; attempt < 2; ++attempt) {
        w.now += 1100ms;
        w.c.tick(w.now);
        for (const auto& op : w.t.take(Kind::snapshot_upload)) {
            w.answer(op, 0, proto::OpStatus::io_error);  // a lost block, say
        }
        w.commit_all();
    }
    BOOST_CHECK(w.state(50) == SnapshotState::failing);
    w.c.tick(w.now);
    BOOST_CHECK(w.t.take(Kind::snapshot_upload).empty());
    BOOST_REQUIRE_GT(w.answer_all(Kind::snapshot_abort), 0U);
    w.commit_all();
    BOOST_CHECK(w.state(50) == SnapshotState::failed);
    // A failed snapshot can be deleted; its lineage sweeps.
    BOOST_REQUIRE(w.c.delete_snapshot(50, w.now).has_value());
    w.commit_all();
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.sweeps.size(), 1U);
    BOOST_CHECK(w.t.sweeps.front().remove.empty());  // it has no manifest
}

BOOST_AUTO_TEST_CASE(a_multi_volume_snapshot_is_one_cut_and_one_cut_per_volume_at_a_time,
                     *boost::unit_test::timeout(30)) {
    World w;
    w.volume(1, 100);
    w.volume(2, 200);
    const std::vector<kc::SnapshotSpec> set{{.snapshot_id = 60, .volume_id = 1},
                                            {.snapshot_id = 61, .volume_id = 2}};
    BOOST_REQUIRE(w.c.create_snapshots(set, w.now).has_value());
    const kc::SnapshotSpec later{.snapshot_id = 70, .volume_id = 2};
    BOOST_REQUIRE(w.c.create_snapshots({&later, 1}, w.now).has_value());
    const std::vector<kc::SnapshotSpec> twice{{.snapshot_id = 80, .volume_id = 1},
                                              {.snapshot_id = 81, .volume_id = 1}};
    BOOST_CHECK(w.c.create_snapshots(twice, w.now).error() == Error::bad_spec);
    w.commit_all();
    w.c.tick(w.now);
    w.commit_all();
    BOOST_CHECK(w.state(60) == SnapshotState::cutting);
    BOOST_CHECK(w.state(61) == SnapshotState::cutting);
    BOOST_CHECK(w.state(70) == SnapshotState::queued);  // volume 2 has a cut
    BOOST_CHECK_EQUAL(w.c.snapshot(60)->cut_id, w.c.snapshot(61)->cut_id);
    BOOST_CHECK_EQUAL(w.c.snapshot(60)->set_id, 60U);

    // Volume 1 prepared, volume 2 not yet: no commit anywhere.
    auto prepares = w.t.take(Kind::snapshot_prepare);
    std::set<std::uint64_t> op_ids;
    for (const auto& op : prepares) {
        op_ids.insert(op.op_id);
        if (op.volume_id == 1) {
            w.answer(op, w.led(1, op.server_id));
        }
    }
    BOOST_CHECK_EQUAL(op_ids.size(), 2U);  // one ID per volume of the set
    BOOST_CHECK(w.t.take(Kind::snapshot_commit).empty());
    for (const auto& op : prepares) {
        if (op.volume_id == 2) {
            w.answer(op, w.led(2, op.server_id));
        }
    }
    BOOST_REQUIRE_GT(w.answer_all(Kind::snapshot_commit), 0U);
    w.commit_all();
    BOOST_CHECK(w.state(60) == SnapshotState::uploading);
    BOOST_CHECK(w.state(61) == SnapshotState::uploading);
    w.c.tick(w.now);
    w.commit_all();
    BOOST_CHECK(w.state(70) == SnapshotState::queued);

    // Each volume completes on its own; then the queued one is cut.
    w.answer_all(Kind::snapshot_upload);
    BOOST_REQUIRE_EQUAL(w.t.assembles.size(), 2U);
    const auto cut = w.c.snapshot(61)->cut_id;
    w.c.manifest_assembled(61, cut, name_of(1), w.now);
    w.commit_all();
    BOOST_CHECK(w.state(61) == SnapshotState::completed);
    BOOST_CHECK(w.state(60) == SnapshotState::uploading);
    w.c.tick(w.now);
    w.commit_all();
    BOOST_CHECK(w.state(70) == SnapshotState::cutting);
    BOOST_CHECK_GT(w.c.snapshot(70)->cut_id, cut);
}

BOOST_AUTO_TEST_CASE(a_new_leader_aborts_a_cut_and_resumes_an_upload,
                     *boost::unit_test::timeout(30)) {
    World w;
    w.volume(1, 100);
    w.volume(2, 200);
    const kc::SnapshotSpec a{.snapshot_id = 50, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&a, 1}, w.now).has_value());
    w.commit_all();
    w.cut();
    const kc::SnapshotSpec b{.snapshot_id = 51, .volume_id = 2};
    BOOST_REQUIRE(w.c.create_snapshots({&b, 1}, w.now).has_value());
    w.commit_all();
    w.c.tick(w.now);
    w.commit_all();
    BOOST_CHECK(w.state(51) == SnapshotState::cutting);
    w.c.tick(w.now);
    auto first_uploads = w.t.take(Kind::snapshot_upload);
    BOOST_REQUIRE(!first_uploads.empty());
    w.t.ops.clear();

    // The controller's leader changes: the cut might be open in some
    // groups, so it is aborted and retried; the upload goes again, with the
    // same op IDs (the attempt is committed), so a node replays its answer.
    const auto state = w.c.export_state();
    World x;
    x.leaders = w.leaders;
    x.c.restore(state);
    BOOST_CHECK(x.c.export_state() == state);
    x.report(1);
    x.report(2);
    x.c.tick(x.now);
    BOOST_CHECK(x.t.take(Kind::snapshot_prepare).empty());
    auto aborts = x.t.take(Kind::snapshot_abort);
    BOOST_REQUIRE(!aborts.empty());
    BOOST_CHECK(std::ranges::all_of(aborts, [](const auto& op) { return op.volume_id == 2; }));
    auto uploads = x.t.take(Kind::snapshot_upload);
    BOOST_REQUIRE_EQUAL(uploads.size(), first_uploads.size());
    for (std::size_t i = 0; i < uploads.size(); ++i) {
        BOOST_CHECK_EQUAL(uploads[i].op_id, first_uploads[i].op_id);
    }
    for (const auto& op : aborts) {
        x.answer(op, x.led(2, op.server_id));
    }
    x.commit_all();
    BOOST_CHECK(x.c.snapshot(51)->state == SnapshotState::queued);
    // Cut again, with an ID the old leader never used.
    x.now += 1100ms;
    x.c.tick(x.now);
    x.commit_all();
    BOOST_CHECK(x.c.snapshot(51)->state == SnapshotState::cutting);
    BOOST_CHECK_GE(x.c.snapshot(51)->cut_id, state.next_cut_id);
}

BOOST_AUTO_TEST_CASE(deletion_sweeps_the_lineage_and_erases_it_only_when_nothing_is_left,
                     *boost::unit_test::timeout(30)) {
    World w;
    w.volume(1, 100);
    std::uint64_t cut = 0;
    for (std::uint64_t id : {50U, 51U}) {
        const kc::SnapshotSpec spec{.snapshot_id = id, .volume_id = 1};
        BOOST_REQUIRE(w.c.create_snapshots({&spec, 1}, w.now).has_value());
        w.commit_all();
        w.cut();
        w.c.tick(w.now);
        w.answer_all(Kind::snapshot_upload);
        cut = w.c.snapshot(id)->cut_id;
        w.c.manifest_assembled(id, cut, name_of(static_cast<std::uint8_t>(id)), w.now);
        w.commit_all();
        BOOST_CHECK(w.state(id) == SnapshotState::completed);
    }
    BOOST_CHECK(w.c.export_state().stored == std::vector<std::uint64_t>{100});

    // A third snapshot uploads: deleting the first waits for it.
    const kc::SnapshotSpec third{.snapshot_id = 52, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&third, 1}, w.now).has_value());
    w.commit_all();
    w.cut();
    BOOST_REQUIRE(w.c.delete_snapshot(50, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.state(50) == SnapshotState::deleting);
    BOOST_CHECK(w.c.delete_snapshot(50, w.now).error() == Error::bad_state);
    w.c.tick(w.now);
    BOOST_CHECK(w.t.sweeps.empty());
    auto uploads = w.t.take(Kind::snapshot_upload);
    for (const auto& op : uploads) {
        w.answer(op, w.led(1, op.server_id));
    }
    const auto cut3 = w.c.snapshot(52)->cut_id;
    w.c.manifest_assembled(52, cut3, name_of(52), w.now);
    w.commit_all();
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.sweeps.size(), 1U);
    const auto sweep = w.t.sweeps.front();
    BOOST_CHECK_EQUAL(sweep.lineage_id, 100U);
    BOOST_CHECK(sweep.remove == std::vector{name_of(50)});
    BOOST_CHECK(sweep.keep == (std::vector{name_of(51), name_of(52)}));
    // Parts below the newest completed cut are nobody's base.
    BOOST_CHECK(sweep.floors == (std::vector<std::pair<std::uint64_t, std::uint64_t>>{{1, cut3}}));
    // While it sweeps, no upload of the lineage starts.
    const kc::SnapshotSpec fourth{.snapshot_id = 53, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&fourth, 1}, w.now).has_value());
    w.commit_all();
    w.cut();
    w.c.tick(w.now);
    BOOST_CHECK(w.t.take(Kind::snapshot_upload).empty());
    w.c.lineage_swept(100, true, w.now);
    w.commit_all();
    BOOST_CHECK(w.c.snapshot(50) == nullptr);
    // An answer to an assembly nobody asked for changes nothing.
    w.c.manifest_assembled(53, w.c.snapshot(53)->cut_id, name_of(53), w.now);
    BOOST_CHECK(w.t.proposed.empty());
    w.c.tick(w.now);
    BOOST_REQUIRE_GT(w.answer_all(Kind::snapshot_upload), 0U);

    // Deleting the volume keeps the lineage's key while snapshots remain.
    w.t.sweeps.clear();
    w.c.manifest_assembled(53, w.c.snapshot(53)->cut_id, name_of(53), w.now);
    w.commit_all();
    BOOST_CHECK(w.state(53) == SnapshotState::completed);
    BOOST_REQUIRE(w.c.delete_volume(1, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.t.destroyed.empty());
    for (std::uint64_t id : {51U, 52U, 53U}) {
        BOOST_REQUIRE(w.c.delete_snapshot(id, w.now).has_value());
    }
    w.commit_all();
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.sweeps.size(), 1U);
    BOOST_CHECK(w.t.sweeps.front().keep.empty());
    BOOST_CHECK(w.t.sweeps.front().floors.empty());  // no volume: every part goes
    BOOST_CHECK_EQUAL(w.t.sweeps.front().remove.size(), 3U);
    // A failed sweep is retried after the back-off; the key goes only once
    // one succeeded.
    w.c.lineage_swept(100, false, w.now);
    w.c.tick(w.now);
    BOOST_CHECK_EQUAL(w.t.sweeps.size(), 1U);
    w.now += 1100ms;
    w.c.tick(w.now);
    BOOST_REQUIRE_EQUAL(w.t.sweeps.size(), 2U);
    w.c.lineage_swept(100, true, w.now);
    w.commit_all();
    BOOST_CHECK(w.c.snapshot(51) == nullptr);
    BOOST_CHECK(w.c.export_state().stored.empty());
    BOOST_CHECK(w.t.destroyed == std::vector<std::uint64_t>{100});
    BOOST_CHECK(w.c.lineage_erased(100));
}

BOOST_AUTO_TEST_CASE(a_volume_without_snapshots_still_erases_its_lineage_at_once,
                     *boost::unit_test::timeout(30)) {
    World w;
    w.volume(1, 100);
    const kc::SnapshotSpec spec{.snapshot_id = 50, .volume_id = 1};
    BOOST_REQUIRE(w.c.create_snapshots({&spec, 1}, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.c.delete_volume(1, w.now).error() == Error::snapshotting);  // queued
    BOOST_REQUIRE(w.c.delete_snapshot(50, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.c.snapshot(50) == nullptr);
    BOOST_REQUIRE(w.c.delete_volume(1, w.now).has_value());
    w.commit_all();
    BOOST_CHECK(w.t.destroyed == std::vector<std::uint64_t>{100});
    BOOST_CHECK(w.c.create_snapshots({&spec, 1}, w.now).error() == Error::unknown_volume);
}
