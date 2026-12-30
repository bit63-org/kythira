// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_backend_migration_sim: volumes moving between hold and khold under
// load (.kiro/specs/khold-block-service/ task 20, Requirements 15.3 and
// 15.5): hold -> khold -> hold, attached and detached, and each way
// stopped midway.
//
// Both control planes are the real ones: khold's Controller runs every
// migration's committed state machine, and antikythera's hold volume
// Master (the one kythira's EC2 module links) holds the hold ends. Between
// them sits the host this test plays, as the EC2 data layer will: it
// hears each committed migration state, drives the hold Master through
// the calls the Master documents for a hold end, tells the controller
// when the hold end acted (hold_end_ready), and runs the real Copier in
// state copy. The khold ends are real stripe groups (khold_mirror_side.hpp,
// as in khold_mirror_sim_test) holding the controller's layouts; the
// initiator follows those layouts the way oar-blk's MirrorBackend does
// (antikythera#372): writes to both ends and reads from the source while
// a layout says mirror or copy, and it reports mirroring to the
// controller. The hold data path is modelled: the primary's applied
// ReplicaConfig decides who may write (attachment and generation), a
// mirror target keeps a per-block "awaiting the copier" bit that guest
// writes clear and hydrate writes need, and kind none at cut-over forgets
// the bits; antikythera's own sims cover hold's replication.
//
// Checked afterwards, Requirement 15.5: every block's history is
// linearizable over every end it was served from, final reads included;
// no layout or replica config any server received, and no epoch a khold
// group committed, ever went backwards; the volume ends served by exactly
// one backend (the attachment on one end, no mirror left, every other end
// deleted on both control planes); and the lineage's key was never
// destroyed, so the end that serves can still be read.

#define BOOST_TEST_MODULE khold_backend_migration_sim_test
#include <boost/test/unit_test.hpp>

#include "khold_mirror_side.hpp"
#include "khold_sim.hpp"

#include <kythira/khold/controller/controller.hpp>
#include <kythira/khold/copier.hpp>

#include "hold/master/master.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("khold_backend_migration_sim_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

namespace {

using namespace khold_sim;
namespace kc = kh::controller;
namespace hm = ak::hold::master;
using B = proto::MirrorBackend;

constexpr std::uint64_t volume_blocks = krg::column_blocks;  // one khold group, width 1
constexpr std::uint64_t op_blocks = 4;
constexpr std::uint64_t lineage = khold_test::lineage_id;
constexpr std::uint64_t compute_server = 50;  // the guest's host
constexpr std::uint64_t guest_attachment = 0xA77;
constexpr std::uint64_t copier_server = 1;  // a khold member, also the copier's hold peer
constexpr std::uint64_t copier_attachment = 0xC0;
constexpr std::array<std::uint64_t, 2> hold_servers{11, 12};
constexpr std::uint64_t first_hold_volume = 0x7001;
constexpr std::uint64_t first_khold_volume = khold_test::volume_id;
constexpr auto op_deadline = 4s;
constexpr auto helm_delay = 20ms;     // a layout reaching the guest's helm
constexpr auto report_every = 100ms;  // hold and khold status reports
constexpr auto run_limit = 60s;       // one migration, start to end

auto is_hold(std::uint64_t server) -> bool {
    return std::ranges::find(hold_servers, server) != hold_servers.end();
}
auto is_khold_member(std::uint64_t server) -> bool {
    return std::ranges::find(present, server) != present.end();
}

// One end the initiator sends to, with the generation it presents there.
struct EndRef {
    B backend{B::hold};
    std::uint64_t volume{0};
    std::uint32_t generation{0};
    friend auto operator==(const EndRef&, const EndRef&) -> bool = default;
};

// What the initiator does now: writes go to every end in `writes`, reads
// to `read`.
struct Plan {
    std::vector<EndRef> writes;
    EndRef read;
    [[nodiscard]] auto alone() const -> bool { return writes.size() == 1; }
    [[nodiscard]] auto has(std::uint64_t volume) const -> bool {
        return std::ranges::any_of(writes, [&](const EndRef& e) { return e.volume == volume; });
    }
};

// A modelled hold volume's blocks (shared by its replicas: hold's own
// replication is antikythera's to test). `awaiting` is the mirror
// target's per-block bit: set until a hydrate or a guest write fills it.
struct HoldStore {
    std::map<std::uint64_t, Bytes> blocks;
    std::vector<bool> awaiting;
};

enum class Status : std::uint8_t {
    ok,
    retry,   // not leader, stale, throttled, no answer: try again
    fenced,  // this end does not take this attachment (any more)
};

class Migrations;

class KholdTransport final : public kc::Transport {
public:
    explicit KholdTransport(Migrations& w) : _w{&w} {}
    auto propose(const kc::Decision& d) -> void override;
    auto send_layout(const proto::VolumeLayout& layout) -> void override;
    auto send_volume_deleted(std::uint64_t server, std::uint64_t volume) -> void override {
        (void)server;
        (void)volume;
    }
    auto send_volume_key(const kc::KeyGrant& grant) -> void override { (void)grant; }
    auto destroy_lineage_key(std::uint64_t l) -> void override;
    auto migration_changed(const kc::MigrationRecord& m, bool done) -> void override;

private:
    Migrations* _w;
};

class HoldTransport final : public hm::Transport {
public:
    explicit HoldTransport(Migrations& w) : _w{&w} {}
    auto send_config(const proto::ReplicaConfig& config) -> void override;
    auto send_op(const proto::VolumeOp& op) -> void override;
    auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
        -> void override {
        (void)server;
        (void)volume;
        (void)epoch;
    }
    auto sweep_lineage(std::uint64_t l, std::span<const proto::ManifestName> live)
        -> void override {
        (void)l;
        (void)live;
    }
    auto destroy_lineage_key(std::uint64_t l) -> void override;
    auto send_volume_key(const hm::KeyGrant& grant) -> void override { (void)grant; }

private:
    Migrations* _w;
};

// One leg of a scenario: a migration from one backend to the other.
struct Leg {
    bool to_khold{true};
    bool attached{true};
    // Stop the migration once the copier's mark passes this many blocks.
    std::optional<std::uint64_t> stop_at;
};

struct Params {
    std::uint64_t seed{1};
    std::size_t guests{3};
    double write_ratio{0.6};
    std::chrono::milliseconds copy_pace{40};
    std::chrono::milliseconds copier_lag{30};  // a chunk's read to its hydrate
    std::chrono::milliseconds pre_load{500};   // load before each leg
    std::chrono::milliseconds tail{400};       // load after the last leg
    std::vector<Leg> legs;
};

struct Outcome {
    std::size_t acked_writes{0};
    std::size_t ok_reads{0};
    std::size_t both_ends_writes{0};        // acknowledged by two ends at once
    std::size_t hydrates{0};                // blocks the copier filled on a hold target
    std::size_t hydrates_refused{0};        // blocks a guest write had filled first
    std::vector<kc::MigrationState> ended;  // each leg's last state
    std::optional<EndRef> serving;
};

class Migrations {
public:
    explicit Migrations(Params p) : _p{std::move(p)}, _rng{_p.seed} {
        for (std::uint64_t id = 1; id <= present.size(); ++id) {
            kc::StorageServer s;
            s.server_id = id;
            s.port = khold_test::port;
            s.endpoint = khold_test::endpoint(id);
            s.link_mbps = 25'000;
            s.drives.push_back({.index = 0,
                                .capacity_bytes = std::uint64_t{1} << 40U,
                                .read_iops = 400'000,
                                .write_iops = 200'000});
            BOOST_REQUIRE(_inventory.set_server(s));
        }
        for (const auto id : hold_servers) {
            hm::StorageServer s;
            s.server_id = id;
            s.endpoint = khold_test::endpoint(id);
            s.port = khold_test::port;
            s.capacity_bytes = std::uint64_t{1} << 40U;
            BOOST_REQUIRE(_hold.add_server(s, now()).has_value());
        }
    }

    ~Migrations() { _inbox->close(); }
    Migrations(const Migrations&) = delete;
    Migrations(Migrations&&) = delete;
    auto operator=(const Migrations&) -> Migrations& = delete;
    auto operator=(Migrations&&) -> Migrations& = delete;

    auto run() -> Outcome {
        BOOST_TEST_MESSAGE("khold_backend_migration_sim seed " << _p.seed);
        _guests.resize(_p.guests);
        // The volume starts on hold, attached read-write to the guest.
        const std::uint64_t first = next_hold_volume();
        BOOST_REQUIRE(_hold
                          .create_volume({.volume_id = first,
                                          .lineage_id = lineage,
                                          .capacity_blocks = volume_blocks,
                                          .block_size = bs,
                                          .volume_class = hm::general_class(),
                                          .multi_attach = false,
                                          .source = {}},
                                         now())
                          .has_value());
        attach_hold(first);
        for (const auto& leg : _p.legs) {
            run_leg(leg);
        }
        load_for(_p.tail);
        drain();
        BOOST_REQUIRE_MESSAGE(_plan.has_value(), "seed " << _p.seed << ": nothing serves");
        final_reads();
        check();
        _out.serving = _plan->read;
        BOOST_TEST_MESSAGE(
            "seed " << _p.seed << ": " << _out.acked_writes << " writes, " << _out.ok_reads
                    << " reads, " << _out.both_ends_writes << " on both ends, " << _out.hydrates
                    << " blocks hydrated on hold, " << _out.hydrates_refused << " refused there");
        return _out;
    }

    // ── what the transports deliver ──────────────────────────────────────

    auto proposed(const kc::Decision& d) -> void { _proposals.push_back(d); }
    auto destroyed(const char* backend, std::uint64_t l) -> void {
        BOOST_ERROR("seed " << _p.seed << ": " << backend << " destroyed lineage " << l
                            << "'s key while a volume of it serves");
    }

    // A layout for one server: a khold member gets it in its group (once
    // per epoch), the guest's helm follows it a little later.
    auto layout_sent(const proto::VolumeLayout& l) -> void {
        monotonic("layout", l.server_id, l.volume_id, l.epoch);
        if (l.server_id == compute_server) {
            later(helm_delay, [this, l] { follow(l); });
            return;
        }
        if (!is_khold_member(l.server_id)) {
            return;
        }
        auto& side = side_for(l.volume_id);
        if (l.epoch > side.layout.epoch) {
            side.set_layout(overlay(l));
        }
    }

    auto config_sent(const proto::ReplicaConfig& c) -> void {
        monotonic("replica config", c.server_id, c.volume_id, c.epoch);
        if (!is_hold(c.server_id)) {
            return;  // the guest's host: the initiator follows khold's layouts
        }
        later(jitter(), [this, c] { apply_config(c); });
    }

    auto op_sent(const proto::VolumeOp& op) -> void {
        if (!is_hold(op.server_id) || !std::holds_alternative<proto::DeleteReplica>(op.args)) {
            return;
        }
        later(jitter(), [this, op] {
            _hold_cfg.erase({op.server_id, op.volume_id});
            if (std::ranges::none_of(hold_servers, [&](std::uint64_t s) {
                    return _hold_cfg.contains({s, op.volume_id});
                })) {
                _hold_data.erase(op.volume_id);
            }
            proto::Report r;
            r.server_id = op.server_id;
            r.body = proto::OpOutcome{.volume_id = op.volume_id,
                                      .op_id = op.op_id,
                                      .epoch = op.epoch,
                                      .detail = 0,
                                      .kind = proto::VolumeOpKind::delete_replica,
                                      .status = proto::OpStatus::ok,
                                      .slot = 0};
            _hold.on_report(r, now());
        });
    }

    // Committed inside the controller: acted on from the driving loop.
    auto migration_changed(const kc::MigrationRecord& m, bool done) -> void {
        _inbox->post([this, m, done] { host(m, done); });
    }

private:
    // ── time and the driving loop ─────────────────────────────────────────

    [[nodiscard]] auto now() const -> std::chrono::milliseconds {
        return std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - _t0);
    }

    auto jitter() -> std::chrono::milliseconds {
        return std::chrono::milliseconds{std::uniform_int_distribution<int>{0, 3}(_rng)};
    }

    auto later(std::chrono::milliseconds d, std::function<void()> fn) -> void {
        _timed.emplace(clock_type::now() + d, std::move(fn));
    }

    auto step() -> void {
        for (auto& [_, s] : _sides) {
            s->tick();
        }
        _inbox->run();
        const auto t = clock_type::now();
        while (!_timed.empty() && _timed.begin()->first <= t) {
            auto fn = std::move(_timed.begin()->second);
            _timed.erase(_timed.begin());
            fn();
        }
        commit_proposals();
        report();
        _controller.tick(now());
        commit_proposals();
        _hold.tick(now());
        host_tick();
        expire();
        tick_guests();
        for (auto& [id, s] : _sides) {
            const auto l = s->leader_id();
            if (l != 0) {
                monotonic("committed layout", 0, id, s->group(l)->layout_epoch());
            }
        }
        std::this_thread::sleep_for(2ms);
    }

    // The controller's group commits at once, in order.
    auto commit_proposals() -> void {
        while (!_proposals.empty()) {
            auto d = _proposals.front();
            _proposals.pop_front();
            _controller.committed(d, now());
        }
    }

    auto monotonic(const char* what, std::uint64_t server, std::uint64_t volume,
                   std::uint64_t epoch) -> void {
        auto& last = _epochs[{what, server, volume}];
        BOOST_CHECK_MESSAGE(epoch >= last, "seed " << _p.seed << ": " << what << " for volume "
                                                   << volume << " on server " << server
                                                   << " went back from epoch " << last << " to "
                                                   << epoch);
        last = std::max(last, epoch);
    }

    // Applied epochs to both control planes: every khold member of a
    // volume's controller layout reports what its group committed, every
    // hold server what its replicas applied.
    auto report() -> void {
        const auto t = clock_type::now();
        if (t < _next_report) {
            return;
        }
        _next_report = t + report_every;
        for (auto& [id, side] : _sides) {
            const auto* rec = _controller.volume(id);
            const auto l = side->leader_id();
            if (rec == nullptr || l == 0) {
                continue;
            }
            const auto epoch = std::min(side->group(l)->layout_epoch(), rec->layout.epoch);
            for (const auto& g : rec->layout.groups) {
                for (const auto& m : g.members) {
                    proto::Report r;
                    r.server_id = m.server_id;
                    proto::GroupStatus s;
                    s.entries.push_back({.volume_id = id, .group_id = g.group_id, .epoch = epoch});
                    r.body = s;
                    _controller.on_report(r, now());
                }
            }
        }
        for (const auto server : hold_servers) {
            hold_status(server);
        }
    }

    auto hold_status(std::uint64_t server) -> void {
        proto::ReplicaStatus st;
        for (const auto& [key, c] : _hold_cfg) {
            if (key.first != server) {
                continue;
            }
            const auto m = std::ranges::find(c.members, server, &proto::ReplicaMember::server_id);
            if (m == c.members.end()) {
                continue;
            }
            proto::ReplicaStatusEntry e;
            e.volume_id = c.volume_id;
            e.epoch = c.epoch;
            e.replica_gen = m->replica_gen;
            e.role = m->role;
            e.state = proto::ReplicaState::in_sync;
            st.entries.push_back(e);
        }
        proto::Report r;
        r.server_id = server;
        r.body = st;
        _hold.on_report(r, now());
    }

    auto load_for(std::chrono::milliseconds d) -> void {
        const auto end = clock_type::now() + d;
        while (clock_type::now() < end) {
            step();
            start_ops();
        }
    }

    auto wait_for(const std::function<bool()>& pred, const char* what,
                  std::chrono::milliseconds limit = 20s) -> void {
        const auto end = clock_type::now() + limit;
        while (!pred()) {
            BOOST_REQUIRE_MESSAGE(clock_type::now() < end,
                                  "seed " << _p.seed << ": timed out waiting for " << what);
            step();
        }
    }

    // ── ids ────────────────────────────────────────────────────────────────

    auto next_hold_volume() -> std::uint64_t { return first_hold_volume + _hold_made++; }
    auto next_khold_volume() -> std::uint64_t { return first_khold_volume + _khold_made++; }

    // ── the scenario ───────────────────────────────────────────────────────

    // Attaches the guest to hold volume `v` and waits until it may write.
    auto attach_hold(std::uint64_t v) -> void {
        const auto g =
            _hold.attach(v, guest_attachment, compute_server, proto::AttachMode::rw, now());
        BOOST_REQUIRE(g.has_value());
        wait_for([&] { return hold_applied(v); }, "the hold attach");
        const EndRef e{B::hold, v, *g};
        _plan = Plan{{e}, e};
    }

    // Detaches the guest from where it is served and waits for the fence.
    auto detach() -> void {
        drain();
        BOOST_REQUIRE(_plan && _plan->alone());
        const auto e = _plan->read;
        if (e.backend == B::hold) {
            BOOST_REQUIRE(_hold.detach(e.volume, guest_attachment, now()).has_value());
            wait_for([&] { return _hold.generation_fenced(e.volume, e.generation); },
                     "the hold detach");
        } else {
            BOOST_REQUIRE(_controller.detach(e.volume, guest_attachment, now()).has_value());
            wait_for([&] { return _controller.generation_fenced(e.volume, e.generation); },
                     "the khold detach");
        }
        _plan.reset();
    }

    auto run_leg(const Leg& leg) -> void {
        load_for(_p.pre_load);
        if (!leg.attached) {
            detach();
        }
        const auto from = serving_volume();
        BOOST_REQUIRE(from.has_value());
        const auto id = ++_migration;
        kc::MigrationSpec spec;
        spec.id = id;
        if (leg.to_khold) {
            BOOST_REQUIRE(from->backend == B::hold);
            const auto k = next_khold_volume();
            spec.source = {B::hold, from->volume};
            spec.target = {B::khold, k};
            spec.target_volume = kc::VolumeSpec{
                .volume_id = k, .lineage_id = lineage, .capacity_blocks = volume_blocks};
            spec.capacity_blocks = volume_blocks;
            // The hold volume's attachments as the hold Master holds them.
            spec.attachments = _hold.volume(from->volume)->attachments;
        } else {
            BOOST_REQUIRE(from->backend == B::khold);
            spec.source = {B::khold, from->volume};
            spec.target = {B::hold, next_hold_volume()};
        }
        _ends[id] = {spec.source, spec.target};
        BOOST_REQUIRE_MESSAGE(_controller.start_migration(spec, now()).has_value(),
                              "seed " << _p.seed << ": start_migration refused");
        commit_proposals();
        bool stopped = false;
        std::optional<kc::MigrationState> last;
        const auto end = clock_type::now() + run_limit;
        while (_controller.migration(id) != nullptr || _host.contains(id)) {
            BOOST_REQUIRE_MESSAGE(clock_type::now() < end,
                                  "seed " << _p.seed << ": migration " << id << " did not finish");
            if (const auto* m = _controller.migration(id); m != nullptr) {
                last = m->state;
                if (leg.stop_at && !stopped && m->state == kc::MigrationState::copy && _copier &&
                    _copier->mark() >= *leg.stop_at) {
                    stopped = _controller.stop_migration(id).has_value();
                }
            }
            step();
            if (leg.attached) {
                start_ops();
            }
        }
        _out.ended.push_back(last.value_or(kc::MigrationState::prepare));
        if (!leg.attached) {
            reattach(leg, *last);
        }
        // The guest has followed the last layout.
        wait_for([&] { return _plan && _plan->alone(); }, "the initiator to settle");
    }

    // Where the volume lives once a detached migration ended: attach there.
    auto reattach(const Leg& leg, kc::MigrationState last) -> void {
        const auto& [source, target] = _ends.at(_migration);
        const auto& at = last == kc::MigrationState::cut_over ? target : source;
        (void)leg;
        if (at.backend == B::hold) {
            attach_hold(at.volume_id);
            return;
        }
        const auto g = _controller.attach(at.volume_id, guest_attachment, compute_server,
                                          proto::AttachMode::rw, now());
        BOOST_REQUIRE(g.has_value());
        commit_proposals();
        wait_for([&] { return _plan && _plan->read.volume == at.volume_id; }, "the khold attach");
    }

    // The one end the guest is served from now (a leg starts there).
    [[nodiscard]] auto serving_volume() const -> std::optional<EndRef> {
        if (_plan) {
            return _plan->read;
        }
        // Detached: the last leg's serving end.
        if (_ends.empty()) {
            return EndRef{B::hold, first_hold_volume, 0};
        }
        return _last_serving;
    }

    // ── the host: hold ends and the copier ────────────────────────────────

    struct HostMigration {
        kc::MigrationRecord m;
        std::optional<kc::MigrationState> told;  // the state hold_end_ready() said
        std::function<bool()> ready;
        std::uint32_t copier_generation{0};
        bool copy_done{false};
    };

    [[nodiscard]] auto hold_applied(std::uint64_t v) const -> bool {
        const auto* vol = _hold.volume(v);
        return vol != nullptr && std::ranges::all_of(vol->members, [&](const hm::Member& m) {
                   return m.applied_epoch >= vol->epoch;
               });
    }

    auto host(const kc::MigrationRecord& m, bool done) -> void {
        const bool hold_source = m.source.backend == B::hold;
        const auto hold = hold_source ? m.source.volume_id : m.target.volume_id;
        if (done) {
            if (_copier_for == m.id) {
                _copier.reset();
                _copier_for = 0;
            }
            const bool cut = m.state == kc::MigrationState::cut_over;
            _last_serving = cut ? EndRef{m.target.backend, m.target.volume_id, 0}
                                : EndRef{m.source.backend, m.source.volume_id, 0};
            // The hold end that no longer serves goes; its lineage lives on.
            if ((hold_source && cut) || (!hold_source && !cut)) {
                BOOST_REQUIRE_MESSAGE(_hold.delete_migrated(hold, now()).has_value(),
                                      "seed " << _p.seed << ": the hold end did not go");
            }
            _host.erase(m.id);
            return;
        }
        auto& h = _host[m.id];
        h.m = m;
        h.ready = [] { return true; };
        switch (m.state) {
            case kc::MigrationState::prepare: {
                if (!hold_source) {
                    // A hold target: created awaiting the copier, with the
                    // khold source's attachments verbatim.
                    BOOST_REQUIRE(_hold
                                      .create_volume({.volume_id = hold,
                                                      .lineage_id = lineage,
                                                      .capacity_blocks = m.capacity_blocks,
                                                      .block_size = bs,
                                                      .volume_class = hm::general_class(),
                                                      .multi_attach = false,
                                                      .source = {.kind = proto::SourceKind::mirror,
                                                                 .store_id = 0,
                                                                 .hydrate_mib_per_s = 0,
                                                                 .manifest_name = {}}},
                                                     now())
                                      .has_value());
                    const auto* k = _controller.volume(m.source.volume_id);
                    BOOST_REQUIRE(k != nullptr);
                    BOOST_REQUIRE(
                        _hold.adopt_attachments(hold, k->layout.attachments, now()).has_value());
                }
                const auto g = _hold.attach_copier(hold, copier_attachment, copier_server, now());
                BOOST_REQUIRE(g.has_value());
                h.copier_generation = *g;
                h.ready = [this, hold] { return hold_applied(hold); };
                break;
            }
            case kc::MigrationState::mirror:
                break;
            case kc::MigrationState::copy:
                start_copier(h);
                break;
            case kc::MigrationState::cut_over:
            case kc::MigrationState::stop: {
                if (_copier_for == m.id) {
                    _copier.reset();
                    _copier_for = 0;
                }
                // The ends' attachments that must be fenced on hold: the
                // copier's always; the guests' where hold stops serving.
                std::vector<std::uint32_t> fence;
                const bool cut = m.state == kc::MigrationState::cut_over;
                const auto attachments = _hold.volume(hold)->attachments;
                for (const auto& a : attachments) {
                    if (a.attachment_id == copier_attachment || hold_source == cut) {
                        BOOST_REQUIRE(_hold.detach(hold, a.attachment_id, now()).has_value());
                        fence.push_back(a.generation);
                    }
                }
                if (cut && !hold_source) {
                    BOOST_REQUIRE(_hold.end_mirror(hold, now()).has_value());
                }
                h.ready = [this, hold, fence] {
                    return hold_applied(hold) && std::ranges::all_of(fence, [&](std::uint32_t g) {
                               return _hold.generation_fenced(hold, g);
                           });
                };
                break;
            }
        }
    }

    auto host_tick() -> void {
        for (auto& [id, h] : _host) {
            const auto* m = _controller.migration(id);
            if (m == nullptr) {
                continue;
            }
            if (h.told != m->state && m->state == h.m.state && h.ready()) {
                _controller.hold_end_ready(id, m->state);
                h.told = m->state;
            }
            if (_copier_for == id && _copier) {
                const auto t = clock_type::now();
                if (t >= _copier_turn) {
                    _copier->tick();
                    _copier_turn = t + _p.copy_pace;
                }
                if (h.copy_done && m->state == kc::MigrationState::copy) {
                    (void)_controller.copy_complete(id, now());
                }
            }
        }
    }

    auto start_copier(HostMigration& h) -> void {
        const auto m = h.m;
        const auto gen = h.copier_generation;
        kh::CopierIo io;
        io.read = [this, m, gen](std::uint64_t lba, std::uint32_t n, kh::CopierIo::ReadDone done) {
            // The chunk reaches the copier a while after the source read
            // it, so guest writes land on the target in between: the ones
            // the hydrate must not overwrite.
            auto got = [this, done = std::move(done)](Status s, Bytes data) {
                later(_p.copier_lag, [done, s, data = std::move(data)]() mutable {
                    done(s == Status::ok ? std::optional{std::move(data)} : std::nullopt);
                });
            };
            if (m.source.backend == B::hold) {
                hold_io(m.source.volume_id, copier_attachment, gen, false, true, lba, n, {},
                        std::move(got));
            } else {
                khold_io(m.source.volume_id, proto::HoldV2Role::copier, {}, false, lba, n, {},
                         std::move(got));
            }
        };
        io.hydrate = [this, m, gen](std::uint64_t lba, std::uint32_t n, Bytes data,
                                    kh::CopierIo::WriteDone done) {
            auto ok = [done = std::move(done)](Status s, const Bytes&) { done(s == Status::ok); };
            if (m.target.backend == B::hold) {
                hold_io(m.target.volume_id, copier_attachment, gen, true, true, lba, n,
                        std::move(data), std::move(ok));
            } else {
                khold_io(m.target.volume_id, proto::HoldV2Role::copier, {}, true, lba, n,
                         std::move(data), std::move(ok));
            }
        };
        kh::CopierOptions o;
        o.chunk_blocks = static_cast<std::uint32_t>(unit_blocks);
        o.in_flight = 1;
        o.retry = 30ms;
        o.progress_every = unit_blocks * 4;
        const auto id = m.id;
        _copier = std::make_unique<kh::Copier>(
            m.capacity_blocks, m.copied_blocks, std::move(io), o,
            [this, id](std::uint64_t mark) { (void)_controller.copy_progress(id, mark); },
            [this, id] {
                if (const auto it = _host.find(id); it != _host.end()) {
                    it->second.copy_done = true;
                }
            });
        _copier_for = id;
    }

    // ── hold: the modelled data path ──────────────────────────────────────

    auto apply_config(const proto::ReplicaConfig& c) -> void {
        auto& cur = _hold_cfg[{c.server_id, c.volume_id}];
        if (c.epoch < cur.epoch) {
            return;  // an older resend
        }
        cur = c;
        auto& store = _hold_data[c.volume_id];
        if (c.source.kind == proto::SourceKind::mirror) {
            if (store.awaiting.empty() && store.blocks.empty()) {
                store.awaiting.assign(c.capacity_blocks, true);
            }
        } else {
            store.awaiting.clear();  // cut-over: what nobody stored reads as zeros
        }
        hold_status(c.server_id);
    }

    // The primary's applied config for `volume`, if any replica is primary.
    [[nodiscard]] auto hold_primary(std::uint64_t volume) const -> const proto::ReplicaConfig* {
        for (const auto server : hold_servers) {
            const auto it = _hold_cfg.find({server, volume});
            if (it == _hold_cfg.end()) {
                continue;
            }
            const auto& c = it->second;
            const auto m = std::ranges::find(c.members, server, &proto::ReplicaMember::server_id);
            if (m != c.members.end() && m->role == proto::ReplicaRole::primary) {
                return &c;
            }
        }
        return nullptr;
    }

    using IoDone = std::function<void(Status, Bytes)>;

    // One request to the hold volume's primary: applied a little later,
    // answered a little after that.
    auto hold_io(std::uint64_t volume, std::uint64_t attachment, std::uint32_t generation,
                 bool write, bool copier, std::uint64_t lba, std::uint32_t n, Bytes data,
                 IoDone done) -> void {
        later(jitter(), [this, volume, attachment, generation, write, copier, lba, n,
                         data = std::move(data), done = std::move(done)]() mutable {
            auto [s, out] = hold_apply(volume, attachment, generation, write, copier, lba, n, data);
            later(jitter(), [s = s, out = std::move(out), done = std::move(done)]() mutable {
                done(s, std::move(out));
            });
        });
    }

    auto hold_apply(std::uint64_t volume, std::uint64_t attachment, std::uint32_t generation,
                    bool write, bool copier, std::uint64_t lba, std::uint32_t n, const Bytes& data)
        -> std::pair<Status, Bytes> {
        const auto* c = hold_primary(volume);
        const auto st = _hold_data.find(volume);
        if (c == nullptr || st == _hold_data.end()) {
            return {Status::fenced, {}};
        }
        const auto a =
            std::ranges::find(c->attachments, attachment, &proto::VolumeAttachment::attachment_id);
        if (a == c->attachments.end() || a->generation != generation) {
            return {Status::fenced, {}};
        }
        auto& store = st->second;
        if (!write) {
            Bytes out(std::size_t{n} * bs, std::byte{0});
            for (std::uint32_t b = 0; b < n; ++b) {
                if (const auto it = store.blocks.find(lba + b); it != store.blocks.end()) {
                    std::ranges::copy(it->second,
                                      out.begin() + (static_cast<std::ptrdiff_t>(b) * bs));
                }
            }
            return {Status::ok, std::move(out)};
        }
        if (copier) {
            // Hydrate: only a mirror target, only blocks still awaited.
            if (store.awaiting.empty()) {
                return {Status::fenced, {}};
            }
            for (std::uint32_t b = 0; b < n; ++b) {
                if (store.awaiting[lba + b]) {
                    store.awaiting[lba + b] = false;
                    store.blocks[lba + b] =
                        Bytes{data.begin() + (static_cast<std::ptrdiff_t>(b) * bs),
                              data.begin() + (static_cast<std::ptrdiff_t>(b + 1) * bs)};
                    ++_out.hydrates;
                } else {
                    ++_out.hydrates_refused;
                }
            }
            return {Status::ok, {}};
        }
        BOOST_REQUIRE_MESSAGE(a->mode == proto::AttachMode::rw,
                              "seed " << _p.seed << ": a write on a read-only hold attachment");
        for (std::uint32_t b = 0; b < n; ++b) {
            if (!store.awaiting.empty()) {
                store.awaiting[lba + b] = false;
            }
            store.blocks[lba + b] = Bytes{data.begin() + (static_cast<std::ptrdiff_t>(b) * bs),
                                          data.begin() + (static_cast<std::ptrdiff_t>(b + 1) * bs)};
        }
        return {Status::ok, {}};
    }

    // ── khold: the ends' groups and sessions to them ──────────────────────

    auto side_for(std::uint64_t volume) -> Side& {
        auto& s = _sides[volume];
        if (!s) {
            s = std::make_unique<Side>(_inbox);
            s->layout.epoch = 0;
            s->due = false;
        }
        return *s;
    }

    // The controller's layout on the sim's group: its epoch, flags, mirror
    // section and attachments over the group the Side runs (the
    // controller's placement and group IDs stay the controller's).
    [[nodiscard]] static auto overlay(const proto::VolumeLayout& l) -> proto::VolumeLayout {
        auto out = khold_test::layout(l.epoch, volume_blocks, bs, stripe_unit, 1);
        out.volume_id = l.volume_id;
        out.lineage_id = l.lineage_id;
        out.flags = l.flags;
        out.mirror = l.mirror;
        out.attachments = l.attachments;
        return out;
    }

    struct Session {
        kh::Gateway::SessionId id{0};
        std::uint64_t incarnation{0};
        bool open{false};
        bool hello_sent{false};
        clock_type::time_point hello_at{};
    };
    struct Pending {
        std::function<void(proto::HoldV2Status, const proto::HoldV2Frame*)> done;
        clock_type::time_point sent{};
    };

    // One attempt at the khold volume's believed leader (as in
    // khold_mirror_sim_test): no open session yet answers `retry`;
    // redirects update the guess.
    auto khold_io(std::uint64_t volume, proto::HoldV2Role role, EndRef at, bool write,
                  std::uint64_t lba, std::uint32_t n, Bytes data, IoDone done) -> void {
        const auto sit = _sides.find(volume);
        if (sit == _sides.end()) {
            done(Status::fenced, {});
            return;
        }
        auto& sd = *sit->second;
        auto& guess = _leader[volume];
        if (guess == 0) {
            guess = 1;
        }
        auto& m = sd.members[guess - 1];
        if (!m.gateway) {
            guess = guess % 2 + 1;
            done(Status::retry, {});
            return;
        }
        const auto peer = role == proto::HoldV2Role::copier ? copier_server : compute_server;
        const auto key = std::tuple{volume, guess, static_cast<int>(role), at.generation};
        auto& s = _sessions[key];
        const auto t = clock_type::now();
        if (s.incarnation != m.incarnation ||
            (s.hello_sent && !s.open && t - s.hello_at > attempt_timeout)) {
            s = Session{};
        }
        auto header = [&](proto::HoldV2Opcode op) {
            proto::HoldV2Header h;
            h.opcode = op;
            h.volume_id = volume;
            h.epoch = sd.layout.epoch;  // the helm holds the controller's newest
            if (role == proto::HoldV2Role::initiator) {
                h.attachment_id = guest_attachment;
                h.generation = at.generation;
            }
            return h;
        };
        if (!s.open) {
            if (!s.hello_sent) {
                s.incarnation = m.incarnation;
                s.id = m.gateway->open_session(peer, responder(key, m.incarnation));
                s.hello_sent = true;
                s.hello_at = t;
                auto bytes =
                    proto::encode_hold_v2_frame({.header = header(proto::HoldV2Opcode::hello),
                                                 .payload = proto::HoldV2Hello{role}});
                BOOST_REQUIRE(bytes.has_value());
                (void)m.gateway->on_frame(s.id, *bytes);
            }
            done(Status::retry, {});
            return;
        }
        auto h = header(write ? proto::HoldV2Opcode::write : proto::HoldV2Opcode::read);
        h.request_id = ++_request;
        h.lba = lba;
        h.blocks = n;
        h.group_id = khold_test::first_group_id;
        proto::HoldV2Payload payload = std::monostate{};
        Bytes crcs;
        if (write) {
            crcs = crc_bytes(data);
            payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = data};
            if (role == proto::HoldV2Role::copier) {
                h.flags |= proto::hold_flags::hydrate;
            }
        }
        auto bytes = proto::encode_hold_v2_frame({.header = h, .payload = payload});
        BOOST_REQUIRE(bytes.has_value());
        _pending[h.request_id] = {
            [done = std::move(done), n](proto::HoldV2Status st, const proto::HoldV2Frame* f) {
                if (st == proto::HoldV2Status::ok) {
                    Bytes out;
                    if (f != nullptr) {
                        if (const auto* d = std::get_if<proto::BlockData>(&f->payload)) {
                            for (std::uint32_t b = 0; b < n; ++b) {
                                BOOST_REQUIRE(ak::crc32c::of(d->data.subspan(b * bs, bs)) ==
                                              crc_at(d->crcs, b));
                            }
                            out.assign(d->data.begin(), d->data.end());
                        }
                    }
                    done(Status::ok, std::move(out));
                    return;
                }
                switch (st) {
                    case proto::HoldV2Status::not_leader:
                    case proto::HoldV2Status::stale_epoch:
                    case proto::HoldV2Status::repairing:
                    case proto::HoldV2Status::throttled:
                    case proto::HoldV2Status::io_suspended:
                    case proto::HoldV2Status::unknown_group:
                        done(Status::retry, {});
                        return;
                    case proto::HoldV2Status::fenced:
                        done(Status::fenced, {});
                        return;
                    default:
                        BOOST_ERROR("khold answered status " << static_cast<int>(st));
                        done(Status::retry, {});
                }
            },
            t};
        (void)m.gateway->on_frame(s.id, *bytes);
    }

    using SessionKey = std::tuple<std::uint64_t, std::uint64_t, int, std::uint32_t>;

    auto responder(SessionKey key, std::uint64_t incarnation) -> kh::Gateway::Send {
        return [inbox = _inbox, this, key, incarnation](Bytes b) {
            inbox->post(
                [this, key, incarnation, b = std::move(b)] { deliver(key, incarnation, b); });
        };
    }

    auto deliver(SessionKey key, std::uint64_t incarnation, const Bytes& frame) -> void {
        auto f = proto::decode_hold_v2_frame(frame);
        BOOST_REQUIRE(f.has_value());
        if (f->header.opcode == proto::HoldV2Opcode::hello_ok) {
            auto& s = _sessions[key];
            if (s.incarnation == incarnation && s.hello_sent && !s.open) {
                if (f->header.status == proto::HoldV2Status::ok) {
                    s.open = true;
                } else {
                    s = Session{};
                }
            }
            return;
        }
        const auto it = _pending.find(f->header.request_id);
        if (it == _pending.end()) {
            return;
        }
        auto p = std::move(it->second);
        _pending.erase(it);
        if (f->header.status == proto::HoldV2Status::not_leader) {
            const auto* r = std::get_if<proto::HoldV2Redirect>(&f->payload);
            const auto member = std::get<1>(key);
            _leader[std::get<0>(key)] =
                r != nullptr && r->leader_server != 0 ? r->leader_server : member % 2 + 1;
        }
        p.done(f->header.status, &*f);
    }

    auto expire() -> void {
        const auto t = clock_type::now();
        std::vector<std::function<void(proto::HoldV2Status, const proto::HoldV2Frame*)>> late;
        for (auto it = _pending.begin(); it != _pending.end();) {
            if (t - it->second.sent > attempt_timeout) {
                late.push_back(std::move(it->second.done));
                it = _pending.erase(it);
            } else {
                ++it;
            }
        }
        for (auto& d : late) {
            d(proto::HoldV2Status::io_suspended, nullptr);  // no answer: maybe applied
        }
    }

    // ── the initiator ──────────────────────────────────────────────────────

    // Follows one khold layout as oar-blk's MirrorBackend does: a layout
    // that names this attachment and a mirror phase past prepare means
    // write to both ends and read from the source (and say so to the
    // controller); one without mirror flags that names it means that
    // volume alone; one that no longer names it moves the guest to the
    // other end it was mirroring with.
    auto follow(const proto::VolumeLayout& l) -> void {
        auto& seen = _followed[l.volume_id];
        if (l.epoch <= seen) {
            return;
        }
        seen = l.epoch;
        const auto mine = std::ranges::find(l.attachments, guest_attachment,
                                            &proto::VolumeAttachment::attachment_id);
        const bool named = mine != l.attachments.end() && mine->server_id == compute_server;
        const bool src = (l.flags & proto::layout_flags::mirror_source) != 0;
        const bool tgt = (l.flags & proto::layout_flags::mirror_target) != 0;
        if (named && (src || tgt)) {
            const EndRef k{B::khold, l.volume_id, mine->generation};
            const EndRef other{l.mirror.peer_backend, l.mirror.peer_volume, mine->generation};
            const auto source = src ? k : other;
            const auto target = src ? other : k;
            if (l.mirror.phase == proto::MirrorPhase::prepare) {
                _plan = Plan{{source}, source};
                return;
            }
            _plan = Plan{{source, target}, source};
            proto::Report r;
            r.server_id = compute_server;
            r.body = proto::AttachmentStatus{.attachment_id = guest_attachment,
                                             .volume_id = target.volume,
                                             .generation = mine->generation,
                                             .state = proto::AttachmentState::mirroring};
            _controller.on_report(r, now());
            commit_proposals();
            return;
        }
        if (named) {
            const EndRef k{B::khold, l.volume_id, mine->generation};
            _plan = Plan{{k}, k};
            return;
        }
        if (_plan && _plan->has(l.volume_id)) {
            std::vector<EndRef> rest;
            for (const auto& e : _plan->writes) {
                if (e.volume != l.volume_id) {
                    rest.push_back(e);
                }
            }
            if (rest.empty()) {
                _plan.reset();
            } else {
                _plan = Plan{rest, rest.front()};
            }
        }
    }

    // ── guests ─────────────────────────────────────────────────────────────

    struct Guest {
        bool busy{false};
        std::uint64_t op{0};
        Bytes data;
        std::map<std::uint64_t, bool> acked;  // by end volume
        std::map<std::uint64_t, bool> in_flight;
        std::map<std::uint64_t, std::vector<std::optional<std::uint64_t>>> got;
        clock_type::time_point retry_at{};
        bool sent_any{false};
        bool final_read{false};
    };

    auto start_ops() -> void {
        if (!_plan) {
            return;
        }
        for (std::size_t g = 0; g < _guests.size(); ++g) {
            if (!_guests[g].busy) {
                start_op(g);
            }
        }
    }

    auto start_op(std::size_t gi, std::optional<std::uint64_t> read_at = std::nullopt) -> void {
        auto& g = _guests[gi];
        Op op;
        op.id = _next_op++;
        if (read_at) {
            op.write = false;
            op.lba = *read_at;
        } else {
            op.write = std::uniform_real_distribution<double>{0.0, 1.0}(_rng) < _p.write_ratio;
            for (int tries = 0; tries < 16; ++tries) {
                op.lba = std::uniform_int_distribution<std::uint64_t>{
                    0, (volume_blocks / op_blocks) - 1}(_rng)*op_blocks;
                if (!busy_at(op.lba, gi)) {
                    break;
                }
            }
            if (busy_at(op.lba, gi) || _per_block[op.lba] >= workload_ops_per_block) {
                return;
            }
        }
        ++_per_block[op.lba];
        op.blocks = op_blocks;
        op.invoked = clock_type::now();
        g = Guest{};
        g.busy = true;
        g.op = op.id;
        g.final_read = read_at.has_value();
        if (op.write) {
            g.data.assign(op_blocks * bs, std::byte{0});
            for (std::uint64_t b = 0; b < op_blocks; ++b) {
                stamp(std::span(g.data).subspan(b * bs, bs), op.id, op.lba + b);
            }
        }
        _ops[op.id] = op;
    }

    [[nodiscard]] auto busy_at(std::uint64_t lba, std::size_t except) const -> bool {
        for (std::size_t i = 0; i < _guests.size(); ++i) {
            if (i != except && _guests[i].busy && _ops.at(_guests[i].op).lba == lba) {
                return true;
            }
        }
        return false;
    }

    auto tick_guests() -> void {
        const auto t = clock_type::now();
        for (std::size_t gi = 0; gi < _guests.size(); ++gi) {
            auto& g = _guests[gi];
            if (!g.busy) {
                continue;
            }
            auto& o = _ops.at(g.op);
            if (t - o.invoked > op_deadline) {
                o.maybe_applied = o.write && g.sent_any;
                finish(gi, false);
                continue;
            }
            if (!_plan) {
                continue;  // detached: drain() waits these out
            }
            const auto ends = o.write ? _plan->writes : std::vector<EndRef>{_plan->read};
            if (std::ranges::all_of(ends, [&](const EndRef& e) { return g.acked[e.volume]; })) {
                if (o.write && ends.size() == 2) {
                    ++_out.both_ends_writes;
                }
                if (!o.write) {
                    o.got = g.got[_plan->read.volume];
                }
                finish(gi, true);
                continue;
            }
            if (t < g.retry_at) {
                continue;
            }
            for (const auto& e : ends) {
                if (g.acked[e.volume] || g.in_flight[e.volume]) {
                    continue;
                }
                g.in_flight[e.volume] = true;
                g.sent_any = g.sent_any || o.write;
                const auto op_id = g.op;
                auto done = [this, gi, op_id, e](Status s, Bytes data) {
                    answered(gi, op_id, e, s, data);
                };
                if (e.backend == B::hold) {
                    hold_io(e.volume, guest_attachment, e.generation, o.write, false, o.lba,
                            o.blocks, o.write ? g.data : Bytes{}, std::move(done));
                } else {
                    khold_io(e.volume, proto::HoldV2Role::initiator, e, o.write, o.lba, o.blocks,
                             o.write ? g.data : Bytes{}, std::move(done));
                }
            }
        }
    }

    auto answered(std::size_t gi, std::uint64_t op_id, EndRef e, Status s, const Bytes& data)
        -> void {
        auto& g = _guests[gi];
        if (!g.busy || g.op != op_id) {
            return;
        }
        g.in_flight[e.volume] = false;
        const auto& o = _ops.at(op_id);
        if (s == Status::ok) {
            g.acked[e.volume] = true;
            if (!o.write) {
                auto& got = g.got[e.volume];
                got.clear();
                for (std::uint32_t b = 0; b < o.blocks; ++b) {
                    got.push_back(writer_of(std::span(data).subspan(b * bs, bs), o.lba + b));
                }
            }
            return;
        }
        // Not now, or an end that dropped this attachment: the initiator
        // follows the next layout and the next turn sends where it belongs.
        g.retry_at = clock_type::now() + 20ms;
    }

    auto finish(std::size_t gi, bool ok) -> void {
        auto& g = _guests[gi];
        auto& o = _ops.at(g.op);
        o.ok = ok;
        o.completed = clock_type::now();
        if (ok) {
            ++(o.write ? _out.acked_writes : _out.ok_reads);
        }
        BOOST_REQUIRE_MESSAGE(ok || !g.final_read,
                              "seed " << _p.seed << ": the final read at " << o.lba << " failed");
        g.busy = false;
    }

    auto drain() -> void {
        wait_for(
            [&] { return std::ranges::none_of(_guests, [](const Guest& g) { return g.busy; }); },
            "the guests to drain", op_deadline + 2s);
    }

    auto final_reads() -> void {
        for (std::uint64_t lba = 0; lba < volume_blocks; lba += op_blocks) {
            start_op(0, lba);
            drain();
        }
    }

    // ── Requirement 15.5 ───────────────────────────────────────────────────

    auto check() -> void {
        LinearizabilityChecker checker;
        for (const auto& [_, op] : _ops) {
            checker.add(op);
        }
        const auto bad = checker.check();
        BOOST_REQUIRE_MESSAGE(!bad, "seed " << _p.seed << ": " << bad.value_or(""));

        // Exactly one backend serves: the end the guest reads names the
        // attachment and no mirror; every other end is gone on both
        // control planes; no migration is left.
        const auto on = _plan->read;
        for (std::uint64_t id = 1; id <= _migration; ++id) {
            BOOST_CHECK(_controller.migration(id) == nullptr);
        }
        BOOST_CHECK(_host.empty());
        for (std::uint64_t v = first_hold_volume; v < first_hold_volume + _hold_made; ++v) {
            const auto* vol = _hold.volume(v);
            if (on.backend == B::hold && v == on.volume) {
                BOOST_REQUIRE(vol != nullptr);
                BOOST_CHECK(vol->spec.source.kind == proto::SourceKind::none);
                BOOST_REQUIRE_EQUAL(vol->attachments.size(), 1U);
                BOOST_CHECK_EQUAL(vol->attachments.front().attachment_id, guest_attachment);
                BOOST_CHECK(_hold_data.at(v).awaiting.empty());
            } else {
                BOOST_CHECK_MESSAGE(vol == nullptr, "hold volume " << v << " is still there");
            }
        }
        const auto mirror = proto::layout_flags::mirror_source | proto::layout_flags::mirror_target;
        for (std::uint64_t v = first_khold_volume; v < first_khold_volume + _khold_made; ++v) {
            const auto* rec = _controller.volume(v);
            if (on.backend == B::khold && v == on.volume) {
                BOOST_REQUIRE(rec != nullptr);
                BOOST_CHECK_EQUAL(rec->layout.flags & mirror, 0U);
                BOOST_REQUIRE_EQUAL(rec->layout.attachments.size(), 1U);
                auto& sd = *_sides.at(v);
                BOOST_CHECK(sd.committed(rec->layout.epoch));
                const auto l = sd.group(sd.leader_id())->layout();
                BOOST_REQUIRE(l.has_value());
                BOOST_CHECK_EQUAL(l->flags & mirror, 0U);
                BOOST_CHECK_EQUAL(l->attachments.size(), 1U);
            } else {
                BOOST_CHECK_MESSAGE(rec == nullptr, "khold volume " << v << " is still there");
            }
        }
        BOOST_CHECK(!_controller.lineage_erased(lineage));
        BOOST_CHECK(!_hold.lineage_erased(lineage));
    }

    Params _p;
    std::mt19937_64 _rng;
    clock_type::time_point _t0{clock_type::now()};
    std::shared_ptr<Inbox> _inbox{std::make_shared<Inbox>()};
    std::multimap<clock_type::time_point, std::function<void()>> _timed;
    clock_type::time_point _next_report{};

    // khold's control plane.
    KholdTransport _ktransport{*this};
    kc::Inventory _inventory;
    kc::Controller _controller{_ktransport, _inventory};
    std::deque<kc::Decision> _proposals;
    std::map<std::uint64_t, std::unique_ptr<Side>> _sides;
    std::map<std::uint64_t, std::uint64_t> _leader;
    std::map<SessionKey, Session> _sessions;
    std::map<std::uint64_t, Pending> _pending;
    std::uint64_t _request{0};

    // hold's control plane and the modelled replicas.
    HoldTransport _htransport{*this};
    hm::Master _hold{_htransport, hm::Timing{.retry = hm::Time{200}}};
    std::map<std::pair<std::uint64_t, std::uint64_t>, proto::ReplicaConfig> _hold_cfg;
    std::map<std::uint64_t, HoldStore> _hold_data;

    // The host.
    std::map<std::uint64_t, HostMigration> _host;
    std::map<std::uint64_t, std::pair<kc::MirrorEnd, kc::MirrorEnd>> _ends;
    std::uint64_t _migration{0};
    std::uint64_t _hold_made{0};
    std::uint64_t _khold_made{0};
    std::unique_ptr<kh::Copier> _copier;
    std::uint64_t _copier_for{0};
    clock_type::time_point _copier_turn{};
    std::optional<EndRef> _last_serving;

    // The initiator and its guests.
    std::optional<Plan> _plan;
    std::map<std::uint64_t, std::uint64_t> _followed;
    std::vector<Guest> _guests;
    std::map<std::uint64_t, Op> _ops;
    std::map<std::uint64_t, std::size_t> _per_block;
    std::uint64_t _next_op{1};

    std::map<std::tuple<std::string, std::uint64_t, std::uint64_t>, std::uint64_t> _epochs;
    Outcome _out;
};

auto KholdTransport::propose(const kc::Decision& d) -> void {
    _w->proposed(d);
}
auto KholdTransport::send_layout(const proto::VolumeLayout& layout) -> void {
    _w->layout_sent(layout);
}
auto KholdTransport::destroy_lineage_key(std::uint64_t l) -> void {
    _w->destroyed("khold", l);
}
auto KholdTransport::migration_changed(const kc::MigrationRecord& m, bool done) -> void {
    _w->migration_changed(m, done);
}
auto HoldTransport::send_config(const proto::ReplicaConfig& config) -> void {
    _w->config_sent(config);
}
auto HoldTransport::send_op(const proto::VolumeOp& op) -> void {
    _w->op_sent(op);
}
auto HoldTransport::destroy_lineage_key(std::uint64_t l) -> void {
    _w->destroyed("hold", l);
}

auto params(std::uint64_t seed, std::vector<Leg> legs) -> Params {
    Params p;
    p.seed = seed;
    p.legs = std::move(legs);
    return p;
}

constexpr std::uint64_t midway = volume_blocks / 2;

}  // namespace

BOOST_AUTO_TEST_CASE(hold_to_khold_and_back_attached, *boost::unit_test::timeout(240)) {
    Migrations w{
        params(1, {{.to_khold = true, .attached = true}, {.to_khold = false, .attached = true}})};
    const auto out = w.run();
    BOOST_CHECK(out.ended ==
                (std::vector{kc::MigrationState::cut_over, kc::MigrationState::cut_over}));
    BOOST_REQUIRE(out.serving.has_value());
    BOOST_CHECK(out.serving->backend == B::hold);
    BOOST_CHECK_GT(out.both_ends_writes, 0U);
    BOOST_CHECK_GT(out.hydrates, 0U);
    BOOST_CHECK_GT(out.acked_writes, 40U);
}

BOOST_AUTO_TEST_CASE(hold_to_khold_and_back_detached, *boost::unit_test::timeout(240)) {
    Migrations w{
        params(2, {{.to_khold = true, .attached = false}, {.to_khold = false, .attached = false}})};
    const auto out = w.run();
    BOOST_CHECK(out.ended ==
                (std::vector{kc::MigrationState::cut_over, kc::MigrationState::cut_over}));
    BOOST_REQUIRE(out.serving.has_value());
    BOOST_CHECK(out.serving->backend == B::hold);
    BOOST_CHECK_EQUAL(out.both_ends_writes, 0U);  // nothing to mirror
    BOOST_CHECK_GT(out.hydrates, 0U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(hold_to_khold_stopped_midway_then_again, *boost::unit_test::timeout(240)) {
    // Stopped mid-copy, hold alone serves and the khold target goes; a
    // second attempt then moves the volume all the way.
    Migrations w{params(3, {{.to_khold = true, .attached = true, .stop_at = midway},
                            {.to_khold = true, .attached = true}})};
    const auto out = w.run();
    BOOST_CHECK(out.ended == (std::vector{kc::MigrationState::stop, kc::MigrationState::cut_over}));
    BOOST_REQUIRE(out.serving.has_value());
    BOOST_CHECK(out.serving->backend == B::khold);
    BOOST_CHECK_GT(out.acked_writes, 40U);
}

BOOST_AUTO_TEST_CASE(khold_to_hold_reversed_midway, *boost::unit_test::timeout(240)) {
    // On khold, the move back to hold is stopped mid-copy: khold alone
    // serves and the hold target goes.
    Migrations w{params(4, {{.to_khold = true, .attached = true},
                            {.to_khold = false, .attached = true, .stop_at = midway}})};
    const auto out = w.run();
    BOOST_CHECK(out.ended == (std::vector{kc::MigrationState::cut_over, kc::MigrationState::stop}));
    BOOST_REQUIRE(out.serving.has_value());
    BOOST_CHECK(out.serving->backend == B::khold);
    BOOST_CHECK_GT(out.acked_writes, 40U);
}
