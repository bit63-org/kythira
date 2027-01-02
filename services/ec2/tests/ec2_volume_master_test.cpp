// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The volume master on the volume group's leader
// (`.kiro/specs/ec2-compatible-api/` task 9; Requirements 9.3-9.5, 16.2):
//
// - the group's state machine: batches apply only at their base version,
//   malformed ones are refused, snapshots round-trip;
// - the adapter: decisions are committed before anything they send is
//   released, reports that decide nothing commit nothing, grants need the
//   leader lease, a lost or stale commit releases nothing and rebuilds the
//   master from the log, a new leader waits out the lease from its
//   takeover, volume keys are resent only while allowed;
// - seeded property tests on simulated hold roles: under leader changes,
//   lost commits, crashed and cut-off holds and operator moves, epochs
//   only grow (per recipient and per volume, across leaders), no epoch
//   number is ever sent with two different configs, and at most
//   one hold holds a primary lease for a volume at any instant; a planned
//   fleet drain (helm disconnected longer than the silence limit, with a
//   leader change now and then) changes no epoch and loses no server,
//   while the same disconnections unannounced do.

#define BOOST_TEST_MODULE ec2_volume_master_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_volume_backend.hpp>
#include <kythira/ec2/ec2_volume_group.hpp>
#include <kythira/ec2/ec2_volume_master.hpp>

#include "hold/master/master.hpp"
#include "hold/master/master_state.hpp"
#include "proto/replica_config.hpp"
#include "proto/report.hpp"
#include "proto/volume_op.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
namespace m = ak::hold::master;
namespace p = ak::proto;
using m::Time;

namespace {

constexpr std::uint64_t gib = 1ULL << 30U;
constexpr std::uint64_t compute = 0xC0;
constexpr std::uint16_t hold_port = 7300;
constexpr std::int64_t lease_ms = 4000;

auto lease_wait() -> Time {
    const m::Timing t;
    return Time{t.lease_ms * (100 + t.lease_margin_pct) / 100};
}

auto endpoint(std::uint64_t id) -> p::StorageEndpoint {
    p::StorageEndpoint e{};
    e[0] = std::byte{0xFD};
    e[15] = static_cast<std::byte>(id);
    return e;
}

auto storage(std::uint64_t id) -> m::StorageServer {
    m::StorageServer s;
    s.server_id = id;
    s.endpoint = endpoint(id);
    s.port = hold_port;
    s.rack = static_cast<std::uint32_t>(id);
    s.capacity_bytes = 100 * gib;
    return s;
}

auto spec(std::uint64_t volume, m::VolumeClass cls = m::general_class()) -> m::VolumeSpec {
    m::VolumeSpec s;
    s.volume_id = volume;
    s.lineage_id = volume;
    s.capacity_blocks = gib / p::block_size_4096;
    s.volume_class = cls;
    return s;
}

/// The volume group: a replicated log reduced to its leader's state
/// machine, with answers lost before or after the commit, and snapshot
/// compaction (a new replica's state from snapshot plus tail).
struct group {
    ec2::volume_master_state_machine sm;
    std::uint64_t index = 0;
    std::size_t lose_before = 0;
    std::size_t lose_after = 0;
    std::size_t batches = 0;
    bool readable = true;

    auto commit(std::vector<std::byte> cmd) -> std::optional<std::vector<std::byte>> {
        if (lose_before > 0) {
            --lose_before;
            return std::nullopt;
        }
        auto r = sm.apply(cmd, ++index);
        ++batches;
        if (lose_after > 0) {
            --lose_after;
            return std::nullopt;
        }
        return r;
    }
    auto read() const -> std::optional<ec2::volume_master_view> {
        if (!readable) {
            return std::nullopt;
        }
        return sm.view();
    }
    /// A replica rebuilt from a snapshot replaces this one.
    void compact() {
        ec2::volume_master_state_machine fresh;
        fresh.restore_from_snapshot(sm.get_state(), index);
        BOOST_REQUIRE(fresh.get_state() == sm.get_state());
        sm = std::move(fresh);
    }
};

/// Records what the adapter released.
class recorder final : public ec2::volume_master_sink {
public:
    auto send_config(const p::ReplicaConfig& config) -> void override { configs.push_back(config); }
    auto send_op(const p::VolumeOp& op) -> void override { ops.push_back(op); }
    auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
        -> void override {
        leases.emplace_back(server, volume, epoch);
    }
    auto sweep_lineage(std::uint64_t lineage, std::span<const p::ManifestName> /*live*/)
        -> void override {
        sweeps.push_back(lineage);
    }
    auto destroy_lineage_key(std::uint64_t lineage) -> void override {
        destroyed.push_back(lineage);
    }
    auto send_volume_key(const m::KeyGrant& grant) -> void override { keys.push_back(grant); }
    void clear() {
        configs.clear();
        ops.clear();
        leases.clear();
        keys.clear();
    }

    std::vector<p::ReplicaConfig> configs;
    std::vector<p::VolumeOp> ops;
    std::vector<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>> leases;
    std::vector<std::uint64_t> sweeps;
    std::vector<std::uint64_t> destroyed;
    std::vector<m::KeyGrant> keys;
};

/// A group, a sink and an adapter leading it.
struct rig {
    group g;
    recorder sink;
    bool lease_valid = true;
    std::unique_ptr<ec2::volume_master> vm;
    Time now{1000};

    explicit rig(std::size_t servers = 3) {
        vm = make();
        BOOST_REQUIRE(vm->take_leadership(now));
        for (std::uint64_t s = 1; s <= servers; ++s) {
            BOOST_REQUIRE(vm->add_server(storage(s), now).has_value());
        }
    }
    auto make() -> std::unique_ptr<ec2::volume_master> {
        return std::make_unique<ec2::volume_master>(
            sink, [this](std::vector<std::byte> c) { return g.commit(std::move(c)); },
            [this] { return g.read(); }, [this] { return lease_valid; });
    }
    [[nodiscard]] auto vol(std::uint64_t id) const -> const m::Volume& {
        const auto* v = vm->master()->volume(id);
        BOOST_REQUIRE(v != nullptr);
        return *v;
    }
    [[nodiscard]] auto primary(std::uint64_t id) const -> std::uint64_t {
        for (const auto& mem : vol(id).members) {
            if (mem.role == p::ReplicaRole::primary) {
                return mem.server_id;
            }
        }
        return 0;
    }
    [[nodiscard]] auto secondaries(std::uint64_t id) const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        for (const auto& mem : vol(id).members) {
            if (mem.role == p::ReplicaRole::secondary) {
                out.push_back(mem.server_id);
            }
        }
        return out;
    }
    auto report(std::uint64_t server, p::ReportBody body) -> bool {
        p::Report r;
        r.server_id = server;
        r.body = std::move(body);
        return vm->on_report(r, now);
    }
    auto status(std::uint64_t server, std::uint64_t volume) -> bool {
        const auto& v = vol(volume);
        p::ReplicaStatusEntry e;
        e.volume_id = volume;
        e.epoch = v.epoch;
        for (const auto& mem : v.members) {
            if (mem.server_id == server) {
                e.replica_gen = mem.replica_gen;
                e.role = mem.role;
            }
        }
        e.state = p::ReplicaState::in_sync;
        p::ReplicaStatus rs;
        rs.entries.push_back(e);
        return report(server, rs);
    }
    auto all_status(std::uint64_t volume) -> void {
        const auto members = vol(volume).members;
        for (const auto& mem : members) {
            status(mem.server_id, volume);
        }
    }
    auto heartbeat(std::uint64_t silent = 0) -> void {
        for (std::uint64_t s = 1; s <= 5; ++s) {
            if (s != silent && vm->master()->server_up(s)) {
                report(s, p::ReplicaStatus{});
            }
        }
    }
    auto fault(std::uint64_t reporter, std::uint64_t volume, std::uint64_t suspect) -> void {
        p::VolumeFault f;
        f.volume_id = volume;
        f.epoch = vol(volume).epoch;
        f.suspect = suspect;
        f.kind = p::VolumeFaultKind::primary_timeout;
        f.reporter = p::FaultReporter::hold;
        report(reporter, f);
    }
    /// A new leader, from the log alone.
    auto change_leader() -> void {
        vm->step_down();
        vm = make();
        BOOST_REQUIRE(vm->take_leadership(now));
    }
};

}  // namespace

// ---- the group's state machine ---------------------------------------------

BOOST_AUTO_TEST_SUITE(state_machine)

BOOST_AUTO_TEST_CASE(batches_apply_at_their_base_version) {
    ec2::volume_master_state_machine sm;
    const auto run = [&](const ec2::volume_master_batch& b) {
        return ec2::volume_master_state_machine::decode_result(
            sm.apply(ec2::encode_volume_master_batch(b), sm.last_applied_index() + 1));
    };
    ec2::volume_master_batch b;
    b._base = 0;
    b._taken = 500;
    b._puts = {{"s/0000000000000001", {std::byte{1}}}, {"x", {std::byte{2}}}};
    BOOST_TEST((run(b) == ec2::volume_master_status::ok));
    BOOST_TEST(sm.view()._version == 1U);
    BOOST_TEST(sm.view()._taken == 500);
    BOOST_TEST(sm.view()._records.size() == 2U);
    // The same batch again: computed against version 0, now stale.
    BOOST_TEST((run(b) == ec2::volume_master_status::stale));
    BOOST_TEST(sm.view()._version == 1U);

    ec2::volume_master_batch erase;
    erase._base = 1;
    erase._taken = 600;
    erase._erases = {"s/0000000000000001"};
    BOOST_TEST((run(erase) == ec2::volume_master_status::ok));
    BOOST_TEST(sm.view()._records.size() == 1U);

    // Malformed: empty, a key twice, a missing key erased, an empty or long
    // key, garbage.
    ec2::volume_master_batch bad;
    bad._base = 2;
    BOOST_TEST((run(bad) == ec2::volume_master_status::invalid));
    bad._puts = {{"x", {}}, {"x", {}}};
    BOOST_TEST((run(bad) == ec2::volume_master_status::invalid));
    bad._puts = {{"x", {}}};
    bad._erases = {"x"};
    BOOST_TEST((run(bad) == ec2::volume_master_status::invalid));
    bad._erases = {"v/0000000000000009"};
    BOOST_TEST((run(bad) == ec2::volume_master_status::invalid));
    bad._erases.clear();
    bad._puts = {{"", {}}};
    BOOST_TEST((run(bad) == ec2::volume_master_status::invalid));
    bad._puts = {{"v/00000000000000001", {}}};
    BOOST_TEST((run(bad) == ec2::volume_master_status::invalid));
    BOOST_TEST((ec2::volume_master_state_machine::decode_result(sm.apply(
                    {std::byte{9}, std::byte{9}}, 99)) == ec2::volume_master_status::invalid));
    BOOST_TEST(sm.view()._version == 2U);

    ec2::volume_master_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), 99);
    BOOST_TEST(copy.get_state() == sm.get_state());
    BOOST_TEST(copy.view()._taken == 600);
    BOOST_CHECK_THROW(copy.restore_from_snapshot({std::byte{7}}, 1), ec2::ec2_codec_error);
}

BOOST_AUTO_TEST_CASE(record_keys_sort_by_id) {
    using ec2::volume_master_keys::id_of;
    using ec2::volume_master_keys::key;
    BOOST_TEST(key('v', 0x1A) == "v/000000000000001a");
    BOOST_TEST(key('o', ~0ULL) == "o/ffffffffffffffff");
    BOOST_TEST(key('v', 9) < key('v', 10));
    BOOST_TEST(key('v', 0xFF) < key('v', 0x100));
    BOOST_TEST((id_of("e/000000000000001a") == std::optional<std::uint64_t>{0x1A}));
    BOOST_TEST(!id_of("e/000000000000001A").has_value());  // not canonical
    BOOST_TEST(!id_of("e/1a").has_value());
}

BOOST_AUTO_TEST_SUITE_END()

// ---- the adapter -------------------------------------------------------------

BOOST_AUTO_TEST_SUITE(adapter)

BOOST_AUTO_TEST_CASE(decisions_are_committed_before_anything_is_released) {
    rig r;
    std::size_t released_at_commit = 99;
    std::uint64_t version_at_commit = 0;
    auto vm = std::make_unique<ec2::volume_master>(
        r.sink,
        [&](std::vector<std::byte> c) {
            released_at_commit = r.sink.configs.size();
            version_at_commit = r.g.sm.view()._version;
            return r.g.commit(std::move(c));
        },
        [&] { return r.g.read(); }, [] { return true; });
    BOOST_REQUIRE(vm->take_leadership(r.now));
    r.sink.clear();
    BOOST_REQUIRE(vm->create_volume(spec(10), r.now).has_value());
    BOOST_TEST(released_at_commit == 0U);  // nothing out while proposing
    BOOST_TEST(!r.sink.configs.empty());   // all out once committed
    BOOST_TEST(r.g.sm.view()._version == version_at_commit + 1);
    BOOST_TEST(r.g.sm.view()._records.contains(ec2::volume_master_keys::key('v', 10)));
    // An attach: the key goes out ahead of the config naming it, after the
    // commit.
    r.sink.clear();
    const auto gen = vm->attach(10, 501, compute, p::AttachMode::rw, r.now);
    BOOST_REQUIRE(gen.has_value());
    BOOST_REQUIRE(r.sink.keys.size() == 1U);
    BOOST_TEST(r.sink.keys[0].generation == *gen);
    // A refusal commits nothing and says why.
    const auto version = r.g.sm.view()._version;
    const auto dup = vm->create_volume(spec(10), r.now);
    BOOST_REQUIRE(!dup.has_value());
    BOOST_TEST((dup.error()._kind == ec2::volume_master_failure_kind::refused));
    BOOST_TEST((dup.error()._error == m::Error::duplicate_volume));
    BOOST_TEST(r.g.sm.view()._version == version);
}

BOOST_AUTO_TEST_CASE(reports_that_decide_nothing_commit_nothing) {
    rig r;
    BOOST_REQUIRE(r.vm->create_volume(spec(10), r.now).has_value());
    r.all_status(10);
    BOOST_REQUIRE(r.vm->tick(r.now));  // plans the replicas' scrubs: a decision
    const auto batches = r.g.batches;
    r.sink.clear();
    for (int i = 0; i < 20; ++i) {
        r.now += Time{1000};
        r.heartbeat();
        r.all_status(10);
        BOOST_REQUIRE(r.vm->tick(r.now));
    }
    BOOST_TEST(r.g.batches == batches);
    BOOST_TEST(r.sink.leases.size() == 20U);  // one grant per primary request
    BOOST_TEST(r.sink.configs.empty());
}

BOOST_AUTO_TEST_CASE(no_grants_without_the_leader_lease) {
    rig r;
    BOOST_REQUIRE(r.vm->create_volume(spec(10), r.now).has_value());
    r.sink.clear();
    r.lease_valid = false;
    r.status(r.primary(10), 10);
    BOOST_TEST(r.sink.leases.empty());
    r.lease_valid = true;
    r.status(r.primary(10), 10);
    BOOST_TEST(r.sink.leases.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_proposal_lost_before_commit_releases_nothing) {
    rig r;
    r.sink.clear();
    r.g.lose_before = 1;
    const auto created = r.vm->create_volume(spec(10), r.now);
    BOOST_REQUIRE(!created.has_value());
    BOOST_TEST((created.error()._kind == ec2::volume_master_failure_kind::not_committed));
    BOOST_TEST(r.sink.configs.empty());
    BOOST_TEST(r.vm->leading());
    BOOST_TEST(r.vm->master()->volume(10) == nullptr);  // rebuilt from the log
    BOOST_TEST(r.vm->create_volume(spec(10), r.now).has_value());
}

BOOST_AUTO_TEST_CASE(an_answer_lost_after_commit_is_recovered_from_the_log) {
    rig r;
    BOOST_REQUIRE(r.vm->create_volume(spec(10), r.now).has_value());
    r.all_status(10);
    r.sink.clear();
    r.g.lose_after = 1;
    const auto attached = r.vm->attach(10, 501, compute, p::AttachMode::rw, r.now);
    BOOST_REQUIRE(!attached.has_value());
    BOOST_TEST((attached.error()._kind == ec2::volume_master_failure_kind::not_committed));
    BOOST_TEST(r.sink.configs.empty());
    BOOST_TEST(r.sink.keys.empty());
    // The log has it: the rebuilt master knows the attachment and sends its
    // configs again once the retry interval passed; the key goes when helm
    // asks for it.
    BOOST_REQUIRE(r.vol(10).attachments.size() == 1U);
    const auto epoch = r.vol(10).epoch;
    r.now += Time{1000};
    BOOST_REQUIRE(r.vm->tick(r.now));
    BOOST_TEST(std::ranges::any_of(r.sink.configs, [&](const p::ReplicaConfig& c) {
        return c.server_id == r.primary(10) && c.epoch == epoch;
    }));
    BOOST_TEST(!r.vm->resend_volume_key(compute + 1, 10, 501));  // not its server
    BOOST_TEST(r.vm->resend_volume_key(compute, 10, 501));
    BOOST_REQUIRE(r.sink.keys.size() == 1U);
    BOOST_TEST(r.sink.keys[0].attachment_id == 501U);
    BOOST_REQUIRE(r.vm->detach(10, 501, r.now).has_value());
    BOOST_TEST(!r.vm->resend_volume_key(compute, 10, 501));
}

BOOST_AUTO_TEST_CASE(a_deposed_leader_cannot_commit_over_its_successor) {
    rig r;
    BOOST_REQUIRE(r.vm->create_volume(spec(10), r.now).has_value());
    // A second leader takes over and commits; the first has not noticed.
    auto next = r.make();
    BOOST_REQUIRE(next->take_leadership(r.now));
    BOOST_REQUIRE(next->create_volume(spec(20), r.now).has_value());
    r.sink.clear();
    const auto late = r.vm->create_volume(spec(30), r.now);
    BOOST_REQUIRE(!late.has_value());
    BOOST_TEST((late.error()._kind == ec2::volume_master_failure_kind::not_committed));
    BOOST_TEST(r.sink.configs.empty());
    // Rebuilt from the log, it now sees its successor's decision, not its
    // own.
    BOOST_TEST(r.vm->master()->volume(20) != nullptr);
    BOOST_TEST(r.vm->master()->volume(30) == nullptr);
}

BOOST_AUTO_TEST_CASE(a_new_leader_waits_out_the_lease_from_its_takeover) {
    rig r{4};
    BOOST_REQUIRE(r.vm->create_volume(spec(10, m::provisioned_class()), r.now).has_value());
    r.all_status(10);
    const auto p0 = r.primary(10);
    const auto secs = r.secondaries(10);
    r.fault(secs[0], 10, p0);
    BOOST_REQUIRE(r.vol(10).failover);
    // The old leader would promote at now + lease_wait(); the new one,
    // taking over 3 s later, waits lease_wait() from then.
    r.now += Time{3000};
    r.change_leader();
    BOOST_TEST(r.vol(10).failover);
    const auto epoch = r.vol(10).epoch;
    r.now += lease_wait() - Time{1};
    r.heartbeat(p0);
    BOOST_REQUIRE(r.vm->tick(r.now));
    BOOST_TEST(r.primary(10) == p0);
    r.now += Time{1};
    BOOST_REQUIRE(r.vm->tick(r.now));
    BOOST_TEST(r.primary(10) != p0);
    BOOST_TEST(r.vol(10).epoch > epoch);
}

BOOST_AUTO_TEST_CASE(corrupt_or_unreadable_state_leaves_no_leader) {
    rig r;
    BOOST_REQUIRE(r.vm->create_volume(spec(10), r.now).has_value());
    r.g.readable = false;
    auto next = r.make();
    BOOST_TEST(!next->take_leadership(r.now));
    BOOST_TEST(!next->leading());
    const auto refused = next->create_volume(spec(20), r.now);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error()._kind == ec2::volume_master_failure_kind::not_leader));
    r.g.readable = true;

    // A record whose key names another volume.
    auto view = r.g.sm.view();
    auto bytes = view._records.at(ec2::volume_master_keys::key('v', 10));
    view._records.emplace(ec2::volume_master_keys::key('v', 11), bytes);
    BOOST_TEST(!ec2::volume_master_state_of(view).has_value());
    view = r.g.sm.view();
    view._records.emplace("q/0000000000000001", std::vector<std::byte>{});
    BOOST_TEST(!ec2::volume_master_state_of(view).has_value());
    view = r.g.sm.view();
    BOOST_REQUIRE(ec2::volume_master_state_of(view).has_value());
    BOOST_TEST((ec2::volume_master_state_of(view)->volumes.size() == 1U));
}

BOOST_AUTO_TEST_SUITE_END()

// ---- properties on simulated hold roles -------------------------------------

namespace {

constexpr std::uint64_t holds_n = 5;
constexpr Time step{100};

/// One storage server's hold role as the master sees it through helm.
struct sim_hold {
    bool up = true;
    bool cut = false;        ///< partitioned from everything, still serving its lease
    bool helm_away = false;  ///< its helm link is closed (a fleet move); data path fine
    Time back{0};            ///< when a crash, cut or move ends
    std::map<std::uint64_t, p::ReplicaConfig> config;
    std::map<std::uint64_t, Time> requested;
    std::map<std::uint64_t, Time> lease_until;
    std::map<std::uint64_t, Time> joined_at;
    std::vector<p::OpOutcome> outcomes;
};

/// Simulated holds, helm links and the volume group; the master leads it
/// from one adapter at a time.
class world final : public ec2::volume_master_sink {
public:
    explicit world(std::uint32_t seed) : _rng{seed} {
        for (std::uint64_t s = 1; s <= holds_n; ++s) {
            holds[s];
        }
        elect();
        for (std::uint64_t s = 1; s <= holds_n; ++s) {
            BOOST_REQUIRE(leader->add_server(storage(s), now).has_value());
        }
        BOOST_REQUIRE(leader->create_volume(spec(10), now).has_value());
        BOOST_REQUIRE(leader->create_volume(spec(20, m::provisioned_class()), now).has_value());
        BOOST_REQUIRE(leader->create_volume(spec(30), now).has_value());
        BOOST_REQUIRE(leader->attach(10, 501, compute, p::AttachMode::rw, now).has_value());
    }

    // ---- the sink: what reaches the holds ------------------------------------
    auto send_config(const p::ReplicaConfig& c) -> void override {
        auto& last = _sent_epoch[{c.server_id, c.volume_id}];
        BOOST_TEST_REQUIRE(c.epoch >= last, "config epoch went back for server "
                                                << c.server_id << " volume " << c.volume_id);
        last = c.epoch;
        // One config per epoch: an epoch number never names two configs,
        // which a decision released before its commit and then lost would.
        const auto [it0, fresh] = _sent.try_emplace({c.server_id, c.volume_id, c.epoch}, c);
        BOOST_TEST_REQUIRE((fresh || it0->second == c),
                           "two configs at epoch " << c.epoch << " for volume " << c.volume_id);
        if (!holds.contains(c.server_id) || !reachable(c.server_id)) {
            return;
        }
        auto& h = holds.at(c.server_id);
        const auto it = h.config.find(c.volume_id);
        if (it != h.config.end() && it->second.epoch > c.epoch) {
            return;  // fenced: the hold refuses an older epoch
        }
        h.config[c.volume_id] = c;
        const auto* self = member(c, c.server_id);
        if (self == nullptr || self->role != p::ReplicaRole::primary) {
            h.lease_until.erase(c.volume_id);  // demoted: stops serving at once
        }
        if (self != nullptr && self->role == p::ReplicaRole::joining &&
            !h.joined_at.contains(c.volume_id)) {
            h.joined_at[c.volume_id] = now;
        }
        if (self == nullptr || self->role != p::ReplicaRole::joining) {
            h.joined_at.erase(c.volume_id);
        }
    }
    auto send_op(const p::VolumeOp& op) -> void override {
        if (!holds.contains(op.server_id) || !reachable(op.server_id)) {
            return;
        }
        p::OpOutcome o;
        o.volume_id = op.volume_id;
        o.op_id = op.op_id;
        o.epoch = op.epoch;
        o.kind = p::volume_op_kind(op.args);
        o.status = p::OpStatus::ok;
        holds.at(op.server_id).outcomes.push_back(o);
    }
    auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
        -> void override {
        if (!holds.contains(server) || !reachable(server)) {
            return;
        }
        auto& h = holds.at(server);
        const auto it = h.config.find(volume);
        if (it == h.config.end() || it->second.epoch != epoch) {
            return;
        }
        const auto* self = member(it->second, server);
        if (self != nullptr && self->role == p::ReplicaRole::primary) {
            h.lease_until[volume] = h.requested[volume] + Time{lease_ms};
        }
    }
    auto sweep_lineage(std::uint64_t /*lineage*/, std::span<const p::ManifestName> /*live*/)
        -> void override {}
    auto destroy_lineage_key(std::uint64_t /*lineage*/) -> void override {}
    auto send_volume_key(const m::KeyGrant& /*grant*/) -> void override {}

    // ---- the run -------------------------------------------------------------
    struct options {
        bool faults = true;          ///< crashes, cuts, lost commits, operator moves
        bool fleet_moves = false;    ///< planned helm disconnections
        bool announce_moves = true;  ///< tell the master about them
        bool leader_changes = true;
    };

    auto run(Time duration, const options& o) -> void {
        const Time stop = now + duration;
        while (now < stop) {
            advance(o);
        }
        // Everything heals, then settles.
        for (auto& [id, h] : holds) {
            h.up = true;
            h.cut = false;
            h.helm_away = false;
        }
        _drains.clear();
        const Time settled = now + Time{120'000};
        while (now < settled) {
            advance(options{.faults = false,
                            .fleet_moves = false,
                            .announce_moves = true,
                            .leader_changes = false});
        }
    }

    auto advance(const options& o) -> void {
        now += step;
        if (!leader && now >= _leaderless_until) {
            elect();
        }
        heal_and_break(o);
        if (leader) {
            for (const auto& [server, deadline] : _drains) {
                if (o.announce_moves) {
                    leader->reconnecting(server, deadline);
                }
            }
            std::set<std::uint64_t> up;
            for (std::uint64_t s = 1; s <= holds_n; ++s) {
                if (leader->master()->server_up(s)) {
                    up.insert(s);
                }
            }
            leader->tick(now);
            if (leader->leading()) {
                for (const auto s : up) {
                    lost_servers += leader->master()->server_up(s) ? 0 : 1;
                }
            }
        }
        if (now.count() % 1000 == 0) {
            report_all();
        }
        check();
    }

    auto check() -> void {
        for (const std::uint64_t vol : {10, 20, 30}) {
            int holders = 0;
            for (const auto& [id, h] : holds) {
                const auto it = h.config.find(vol);
                const auto lease = h.lease_until.find(vol);
                if (h.up && it != h.config.end() && lease != h.lease_until.end() &&
                    lease->second > now) {
                    const auto* self = member(it->second, id);
                    if (self != nullptr && self->role == p::ReplicaRole::primary) {
                        ++holders;
                    }
                }
            }
            BOOST_TEST_REQUIRE(holders <= 1, "two primaries hold leases for volume "
                                                 << vol << " at " << now.count() << " ms");
            if (leader) {
                const auto* v = leader->master()->volume(vol);
                BOOST_REQUIRE(v != nullptr);
                auto& seen = _epoch_seen[vol];
                BOOST_TEST_REQUIRE(v->epoch >= seen, "volume " << vol << " epoch went back");
                seen = v->epoch;
            }
        }
    }

    [[nodiscard]] auto epoch(std::uint64_t vol) const -> std::uint64_t {
        return _epoch_seen.at(vol);
    }
    [[nodiscard]] auto healthy() const -> bool {
        if (!leader) {
            return false;
        }
        const auto& master = *leader->master();
        for (const std::uint64_t vol : {10, 20, 30}) {
            const auto* v = master.volume(vol);
            const auto in_sync = std::ranges::count_if(v->members, [](const m::Member& mem) {
                return mem.role == p::ReplicaRole::primary || mem.role == p::ReplicaRole::secondary;
            });
            if (v->failover || v->move || in_sync != v->spec.volume_class.replicas ||
                (v->flags & p::replica_flags::io_suspended) != 0) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto all_servers_up() const -> bool {
        for (std::uint64_t s = 1; s <= holds_n; ++s) {
            if (leader && !leader->master()->server_up(s)) {
                return false;
            }
        }
        return true;
    }

    std::map<std::uint64_t, sim_hold> holds;
    std::unique_ptr<ec2::volume_master> leader;
    group g;
    Time now{0};
    std::size_t leader_changes = 0;
    std::size_t lost_commits = 0;
    std::size_t lost_servers = 0;

private:
    static auto member(const p::ReplicaConfig& c, std::uint64_t server) -> const p::ReplicaMember* {
        const auto it = std::ranges::find(c.members, server, &p::ReplicaMember::server_id);
        return it == c.members.end() ? nullptr : &*it;
    }
    [[nodiscard]] auto reachable(std::uint64_t server) const -> bool {
        const auto& h = holds.at(server);
        return h.up && !h.cut && !h.helm_away;
    }
    auto pick(std::size_t n) -> std::size_t { return static_cast<std::size_t>(_rng() % n); }

    auto elect() -> void {
        leader = std::make_unique<ec2::volume_master>(
            *this, [this](std::vector<std::byte> c) { return g.commit(std::move(c)); },
            [this] { return g.read(); }, [] { return true; });
        BOOST_REQUIRE(leader->take_leadership(now));
    }

    auto heal_and_break(const options& o) -> void {
        int unavailable = 0;
        for (auto& [id, h] : holds) {
            if ((!h.up || h.cut || h.helm_away) && now >= h.back) {
                if (!h.up) {
                    h.lease_until.clear();  // a restarted hold has no lease
                }
                h.up = true;
                h.cut = false;
                h.helm_away = false;
                _drains.erase(id);
            }
            unavailable += (!h.up || h.cut) ? 1 : 0;
        }
        if (now.count() % 1000 != 0) {
            return;
        }
        if (o.leader_changes && leader && pick(10) == 0) {
            leader->step_down();
            leader.reset();
            _leaderless_until = now + Time{700};
            ++leader_changes;
        }
        if (o.fleet_moves && pick(8) == 0) {
            const std::uint64_t s = 1 + pick(holds_n);
            auto& h = holds.at(s);
            if (h.up && !h.cut && !h.helm_away) {
                // helm reconnects to another fleet node within 5 to 14 s:
                // past server_silence, inside the 15 s deadline.
                h.helm_away = true;
                h.back = now + Time{static_cast<Time::rep>(5000 + pick(9000))};
                _drains[s] = now + Time{15'000};
            }
        }
        if (!o.faults) {
            return;
        }
        if (unavailable == 0 && pick(6) == 0) {
            const std::uint64_t s = 1 + pick(holds_n);
            auto& h = holds.at(s);
            h.back = now + Time{static_cast<Time::rep>(3000 + pick(20'000))};
            if (pick(2) == 0) {
                h.up = false;  // crash: stops serving at once
                h.lease_until.clear();
            } else {
                h.cut = true;  // partition: serves until its lease runs out
            }
        }
        if (pick(15) == 0) {
            if (pick(2) == 0) {
                g.lose_before = 1;
            } else {
                g.lose_after = 1;
            }
            ++lost_commits;
        }
        if (pick(40) == 0) {
            g.compact();
        }
        if (leader && pick(12) == 0) {
            const std::uint64_t vol = 10 * (1 + pick(3));
            const auto* v = leader->master()->volume(vol);
            if (pick(2) == 0 && !v->members.empty()) {
                const auto from = v->members[pick(v->members.size())].server_id;
                static_cast<void>(leader->move_replica(vol, from, 0, now));
            } else if (vol == 30) {
                static_cast<void>(leader->set_class(vol,
                                                    v->spec.volume_class.replicas == 2
                                                        ? m::provisioned_class()
                                                        : m::general_class(),
                                                    now));
            }
        }
    }

    /// Every hold whose helm is connected reports its replicas' status (its
    /// lease requests as primary) and op outcomes; members of a volume whose
    /// primary they cannot reach report it.
    auto report_all() -> void {
        for (auto& [id, h] : holds) {
            if (!reachable(id)) {
                continue;
            }
            p::ReplicaStatus rs;
            for (const auto& [vol, c] : h.config) {
                const auto* self = member(c, id);
                if (self == nullptr) {
                    continue;
                }
                p::ReplicaStatusEntry e;
                e.volume_id = vol;
                e.epoch = c.epoch;
                e.replica_gen = self->replica_gen;
                e.role = self->role;
                e.state = p::ReplicaState::in_sync;
                if (self->role == p::ReplicaRole::joining) {
                    const auto j = h.joined_at.find(vol);
                    e.state = j != h.joined_at.end() && now - j->second >= Time{2000}
                                  ? p::ReplicaState::in_sync
                                  : p::ReplicaState::joining;
                }
                e.last_seq = static_cast<std::uint64_t>(now.count());
                e.commit_seq = e.last_seq;
                if (self->role == p::ReplicaRole::primary) {
                    h.requested[vol] = now;
                }
                rs.entries.push_back(e);
            }
            deliver(id, rs);
            auto outcomes = std::move(h.outcomes);
            h.outcomes.clear();
            for (const auto& o : outcomes) {
                deliver(id, o);
            }
            // A primary that does not replicate to it.
            for (const auto& [vol, c] : h.config) {
                const auto* self = member(c, id);
                if (self == nullptr || self->role != p::ReplicaRole::secondary) {
                    continue;
                }
                for (const auto& mem : c.members) {
                    if (mem.role != p::ReplicaRole::primary) {
                        continue;
                    }
                    const auto& ph = holds.at(mem.server_id);
                    if (!ph.up || ph.cut) {
                        p::VolumeFault f;
                        f.volume_id = vol;
                        f.epoch = c.epoch;
                        f.suspect = mem.server_id;
                        f.kind = p::VolumeFaultKind::primary_timeout;
                        f.reporter = p::FaultReporter::hold;
                        deliver(id, f);
                    }
                }
            }
        }
    }

    auto deliver(std::uint64_t server, p::ReportBody body) -> void {
        if (!leader) {
            return;  // no leader elected: the report goes nowhere
        }
        p::Report r;
        r.server_id = server;
        r.body = std::move(body);
        leader->on_report(r, now);
    }

    std::mt19937 _rng;
    Time _leaderless_until{0};
    std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t> _sent_epoch;
    std::map<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>, p::ReplicaConfig> _sent;
    std::map<std::uint64_t, std::uint64_t> _epoch_seen;
    std::map<std::uint64_t, Time> _drains;  // server -> reconnection deadline
};

}  // namespace

BOOST_AUTO_TEST_SUITE(properties)

BOOST_AUTO_TEST_CASE(epochs_grow_and_one_lease_holder_across_leader_changes) {
    std::size_t changes = 0;
    std::size_t lost = 0;
    std::uint64_t epochs = 0;
    for (std::uint32_t seed = 1; seed <= 25; ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            world w{seed};
            w.run(Time{180'000}, {});
            BOOST_TEST(w.healthy());
            changes += w.leader_changes;
            lost += w.lost_commits;
            for (const std::uint64_t vol : {10, 20, 30}) {
                epochs += w.epoch(vol);
            }
        }
    }
    BOOST_TEST_MESSAGE(changes << " leader changes, " << lost << " lost commits, " << epochs
                               << " epochs summed over volumes");
    // The run exercised what it claims to.
    BOOST_TEST(changes > 100U);
    BOOST_TEST(lost > 50U);
    BOOST_TEST(epochs > 25U * 3U * 4U);
}

BOOST_AUTO_TEST_CASE(a_planned_fleet_drain_triggers_no_failover) {
    std::size_t moved = 0;
    for (std::uint32_t seed = 1; seed <= 15; ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            world w{seed};
            // Let the initial configs land and every replica report.
            w.run(Time{0}, {.faults = false,
                            .fleet_moves = false,
                            .announce_moves = true,
                            .leader_changes = false});
            std::map<std::uint64_t, std::uint64_t> before;
            for (const std::uint64_t vol : {10, 20, 30}) {
                before[vol] = w.epoch(vol);
            }
            const Time stop = w.now + Time{300'000};
            while (w.now < stop) {
                w.advance({.faults = false,
                           .fleet_moves = true,
                           .announce_moves = true,
                           .leader_changes = true});
                BOOST_TEST_REQUIRE(w.all_servers_up(), "a server was lost at " << w.now.count());
            }
            for (const std::uint64_t vol : {10, 20, 30}) {
                BOOST_TEST(w.epoch(vol) == before[vol]);
            }
            BOOST_TEST(w.lost_servers == 0U);
            moved += w.leader_changes;
        }
    }
    BOOST_TEST(moved > 0U);
}

BOOST_AUTO_TEST_CASE(the_same_disconnections_unannounced_do_fail_over) {
    // The drain test's teeth: without reconnecting(), the master loses the
    // servers and changes epochs.
    std::size_t lost = 0;
    for (std::uint32_t seed = 1; seed <= 5; ++seed) {
        world w{seed};
        w.run(Time{0}, {.faults = false,
                        .fleet_moves = false,
                        .announce_moves = true,
                        .leader_changes = false});
        const Time stop = w.now + Time{300'000};
        while (w.now < stop) {
            w.advance({.faults = false,
                       .fleet_moves = true,
                       .announce_moves = false,
                       .leader_changes = false});
        }
        lost += w.lost_servers;
    }
    BOOST_TEST(lost > 0U);
}

// The volume operations' backend (task 11): EC2 specs become the master's
// calls, the master's volume the condition EC2 states come from.
BOOST_AUTO_TEST_CASE(volume_backend_drives_the_master) {
    rig r;
    ec2::master_volume_backend b(*r.vm, [&r] { return r.now; });
    const ec2::volume_spec gp3{._id = 10,
                               ._lineage = 10,
                               ._capacity_blocks = 10 * gib / 512,
                               ._provisioned = false,
                               ._iops = 3000,
                               ._mib_per_s = 125};
    BOOST_TEST((b.create(gp3) == ec2::volume_refusal::none));
    BOOST_TEST((b.create(gp3) == ec2::volume_refusal::none));  // a retry
    auto other = gp3;
    other._lineage = 11;
    BOOST_TEST((b.create(other) == ec2::volume_refusal::other));
    // hold restores nothing and takes no snapshots (task 12: khold's).
    auto restored = gp3;
    restored._id = 12;
    restored._source = ec2::volume_source{._kind = ec2::volume_source::kind::snapshot, ._id = 1};
    BOOST_TEST((b.create(restored) == ec2::volume_refusal::unsupported));
    const std::array cut{ec2::snapshot_spec{._id = 1, ._volume = 10}};
    BOOST_TEST((b.create_snapshots(cut) == ec2::volume_refusal::unsupported));
    BOOST_TEST(!b.snapshot_condition(1).has_value());
    const auto& v = r.vol(10);
    BOOST_TEST(v.spec.block_size == 512U);
    BOOST_TEST(v.spec.volume_class.replicas == 2U);
    BOOST_TEST(v.qos.iops == 3000U);
    auto c = b.condition(10).value();
    BOOST_TEST(c._members == 2U);
    BOOST_TEST(c._reported == 0U);
    r.all_status(10);
    c = b.condition(10).value();
    BOOST_TEST(c._reported == 2U);
    BOOST_TEST(c._in_sync == 2U);
    BOOST_TEST(c._replicas == 2U);
    BOOST_TEST(c._serving);
    BOOST_TEST(!c._io_suspended);

    // gp3 -> io2 at twice the size: grow, then the class with its QoS.
    auto io2 = gp3;
    io2._capacity_blocks *= 2;
    io2._provisioned = true;
    io2._iops = 8000;
    io2._mib_per_s = 1000;
    BOOST_TEST((b.modify(io2) == ec2::volume_refusal::none));
    BOOST_TEST(r.vol(10).spec.capacity_blocks == 20 * gib / 512);
    BOOST_TEST(r.vol(10).spec.volume_class.replicas == 3U);
    BOOST_TEST(b.condition(10)->_replicas == 3U);
    BOOST_TEST(b.condition(10)->_in_sync < 3U);  // the third replica is joining
    // QoS alone.
    io2._iops = 9000;
    BOOST_TEST((b.modify(io2) == ec2::volume_refusal::none));
    BOOST_TEST(r.vol(10).qos.iops == 9000U);
    auto smaller = io2;
    smaller._capacity_blocks = gib / 512;
    BOOST_TEST((b.modify(smaller) == ec2::volume_refusal::shrink));

    BOOST_TEST((b.enable_io(10) == ec2::volume_refusal::none));  // not suspended: nothing to do

    // Attachments (task 13): a generation, the same one again for a
    // retry, a second writer refused, and the volume in use until the
    // attachment is retired.
    const auto gen = b.attach({._volume = 10, ._attachment = 77, ._server = 900});
    BOOST_REQUIRE(gen.has_value());
    const auto again = b.attach({._volume = 10, ._attachment = 77, ._server = 900});
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST(*again == *gen);
    BOOST_TEST((b.attach({._volume = 10, ._attachment = 78, ._server = 901}).error() ==
                ec2::volume_refusal::attached));
    BOOST_TEST((b.attach({._volume = 99, ._attachment = 79, ._server = 901}).error() ==
                ec2::volume_refusal::unknown));
    BOOST_TEST(b.condition(10)->_attachments == 1U);
    BOOST_TEST((b.destroy(10) == ec2::volume_refusal::attached));
    BOOST_TEST((b.detach(10, 77) == ec2::volume_refusal::none));
    BOOST_TEST(b.condition(10)->_attachments == 0U);
    BOOST_TEST((b.detach(10, 77) == ec2::volume_refusal::none));  // a retry

    BOOST_TEST((b.destroy(10) == ec2::volume_refusal::none));
    BOOST_TEST(!b.condition(10).has_value());
    BOOST_TEST((b.destroy(10) == ec2::volume_refusal::unknown));
    BOOST_TEST((b.modify(io2) == ec2::volume_refusal::unknown));

    // Three replicas need three failure domains.
    rig two(2);
    ec2::master_volume_backend small(*two.vm, [&two] { return two.now; });
    auto p = gp3;
    p._provisioned = true;
    BOOST_TEST((small.create(p) == ec2::volume_refusal::no_placement));
    two.vm->step_down();
    BOOST_TEST((small.create(gp3) == ec2::volume_refusal::unavailable));
}

BOOST_AUTO_TEST_SUITE_END()
