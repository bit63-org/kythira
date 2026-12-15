// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_mirror_sim: a mirror migration between two khold volumes under
// load (.kiro/specs/khold-block-service/ task 18, Requirements 15.3 and
// 15.5; design "Failure cases": mirror migration rows). Each end is a
// stripe group of three members (two data replicas and the witness) on
// its own simulated network, served by the real Gateway and
// RaftLocalGroup. A scripted controller publishes each end's layout per
// migration state (the layouts Controller::start_migration and its
// successors publish, controller.hpp), guests write and read through the
// hold-wire v2 codec as an initiator in that state would (source alone;
// writes to both and reads from the source while mirroring; the target
// alone after cut-over), and the real Copier fills the target with
// hydrate writes over copier sessions. Faults hit one end's leader during
// the copy, or both ends and the controller at cut-over. Afterwards
// every block's history must be linearizable over both ends, and exactly
// one end must serve the volume.
#define BOOST_TEST_MODULE khold_mirror_sim_test
#include <boost/test/unit_test.hpp>

#include "khold_sim.hpp"

#include <kythira/khold/copier.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

// The default (Folly) future backend needs folly::Init before the first
// timed future; the sim's Raft timers are those futures.
#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = 1;
        char* argv0[] = {const_cast<char*>("khold_mirror_sim_test"), nullptr};
        char** argv = argv0;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
BOOST_GLOBAL_FIXTURE(FollyInitFixture);
#endif

namespace {

using namespace khold_sim;

constexpr std::uint64_t volume_blocks = krg::column_blocks;  // one group, width 1
constexpr std::uint64_t op_blocks = 4;
constexpr std::uint64_t source_volume = khold_test::volume_id;
constexpr std::uint64_t target_volume = khold_test::volume_id + 1;
constexpr std::uint64_t copier_server = 1;  // a member of both ends' groups
constexpr std::array<std::uint64_t, 3> present{1, 2, 3};
constexpr auto attempt_timeout = 400ms;
constexpr auto op_deadline = 4s;

// Callbacks from Raft and gateway threads; the driving thread runs them.
struct Inbox {
    std::mutex mu;
    std::deque<std::function<void()>> work;
    bool closed{false};
    auto post(std::function<void()> fn) -> void {
        const std::lock_guard lock{mu};
        if (!closed) {
            work.push_back(std::move(fn));
        }
    }
    auto close() -> void {
        std::deque<std::function<void()>> dropped;
        const std::lock_guard lock{mu};
        closed = true;
        dropped.swap(work);
    }
    auto run() -> void {
        std::deque<std::function<void()>> now;
        {
            const std::lock_guard lock{mu};
            now.swap(work);
        }
        for (auto& fn : now) {
            fn();
        }
    }
};

enum class End : std::uint8_t {
    source = 0,
    target = 1
};

// One end: a stripe group's members, their gateways, and the layout the
// controller wants it to hold.
class Side {
public:
    explicit Side(std::shared_ptr<Inbox> in) : inbox{std::move(in)}, cluster{sim_config} {
        cluster.sim.set_multi_hop(false);
        for (const auto id : present) {
            rebuild(id);
        }
    }

    std::shared_ptr<Inbox> inbox;  // first: rebuild() hands it out
    krg::cluster cluster;
    struct Member {
        std::unique_ptr<kh::Gateway> gateway;
        std::shared_ptr<kh::RaftLocalGroup<krg::node_t>> local;
        std::uint64_t incarnation{0};
    };
    std::array<Member, krg::max_members> members{};
    proto::VolumeLayout layout;
    bool due{false};
    clock_type::time_point retry{};
    bool controller_up{true};

    auto node(std::uint64_t id) -> krg::node_t* { return cluster.nodes[id - 1].get(); }
    auto group(std::uint64_t id) -> kh::StripeGroup* { return cluster.members[id - 1].group.get(); }
    [[nodiscard]] auto leader_id() -> std::uint64_t {
        auto* l = cluster.leader();
        return l == nullptr ? 0 : l->get_node_id();
    }

    auto rebuild(std::uint64_t id) -> void {
        auto& m = members[id - 1];
        m.gateway.reset();
        m.local.reset();
        ++m.incarnation;
        auto* n = node(id);
        auto g = cluster.members[id - 1].group;
        if (n == nullptr || g == nullptr) {
            return;
        }
        kh::RaftLocalGroupOptions o;
        o.attempt_timeout = std::chrono::duration_cast<std::chrono::milliseconds>(attempt_timeout);
        m.local = std::make_shared<kh::RaftLocalGroup<krg::node_t>>(
            *n, g, [in = inbox](std::function<void()> fn) { in->post(std::move(fn)); },
            [this, id](kh::BlockRange r, const std::function<void(kh::PeerCopyResult)>& done) {
                done(peer_copy(id, r));
            },
            o);
        m.gateway = std::make_unique<kh::Gateway>();
        m.gateway->add_group(m.local);
    }

    auto restart(std::uint64_t id) -> void {
        members[id - 1].gateway.reset();
        members[id - 1].local.reset();
        cluster.restart(id);
        rebuild(id);
    }

    auto peer_copy(std::uint64_t id, kh::BlockRange r) -> kh::PeerCopyResult {
        for (const std::uint64_t peer : {std::uint64_t{1}, std::uint64_t{2}}) {
            if (peer != id && group(peer) != nullptr &&
                cluster.log_tail(peer) == cluster.log_tail(id)) {
                auto c = group(peer)->copy_out_checked(r);
                if (c.command) {
                    return c;
                }
            }
        }
        return {std::nullopt, false};
    }

    auto set_layout(proto::VolumeLayout next) -> void {
        layout = std::move(next);
        due = true;
    }

    auto tick() -> void {
        cluster.tick();
        propose();
        if (auto* l = cluster.leader(); l != nullptr) {
            const auto id = l->get_node_id();
            if (auto& m = members[id - 1]; m.local) {
                for (const auto o : present) {
                    if (o != id && group(o) != nullptr) {
                        m.local->report_member_suspect(o, group(o)->suspect());
                    }
                }
            }
        }
        for (auto& m : members) {
            if (m.gateway) {
                m.gateway->tick();
            }
        }
    }

    // The controller's layout reaches the leader, which proposes it.
    auto propose() -> void {
        auto* l = cluster.leader();
        const auto now = clock_type::now();
        if (!due || !controller_up || l == nullptr || now < retry) {
            return;
        }
        if (group(l->get_node_id())->layout_epoch() >= layout.epoch) {
            due = false;
            return;
        }
        kh::GroupCommand c;
        c.kind = kh::CommandKind::layout;
        c.payload = khold_test::frame(layout);
        l->submit_command(kh::encode_command(c), 1000ms)
            .thenValue([](auto&&) {})
            .thenError([](const std::exception_ptr&) {})
            .detach();
        retry = now + 300ms;
    }

    // The group committed `epoch` (its leader applied it).
    [[nodiscard]] auto committed(std::uint64_t epoch) -> bool {
        const auto id = leader_id();
        return id != 0 && group(id)->layout_epoch() >= epoch;
    }

    // One leader that has reconciled, both data replicas level, nothing
    // suspect.
    [[nodiscard]] auto settled() -> bool {
        const auto id = leader_id();
        if (id == 0 || !members[id - 1].local || !members[id - 1].local->settled()) {
            return false;
        }
        return group(1)->suspect().empty() && group(2)->suspect().empty() &&
               cluster.log_tail(1) == cluster.log_tail(2) &&
               group(1)->apply_mark() == group(2)->apply_mark();
    }
};

enum class Stage : std::uint8_t {
    prepare,
    mirror,
    copy,
    cut_over,
    stop
};

enum class MirrorFault : std::uint8_t {
    none,
    source_failover,  // the source's leader restarts mid-copy
    target_failover,  // the target's leader restarts mid-copy
    cutover_leaders,  // both leaders restart at cut-over, the controller pauses
    stop_midway,      // the migration stops mid-copy
};

struct Params {
    std::uint64_t seed{1};
    std::size_t guests{3};
    double write_ratio{0.6};
    MirrorFault fault{MirrorFault::none};
    std::chrono::milliseconds copy_pace{25};  // one copier turn per pace
    // Load on the source alone before the mirror starts: what only the
    // copy can carry over.
    std::chrono::milliseconds pre_load{600};
    std::chrono::milliseconds tail{400};  // load after the last stage
};

struct Outcome {
    std::size_t acked_writes{0};
    std::size_t ok_reads{0};
    std::uint64_t copier_chunks{0};
    std::uint64_t copier_retries{0};
    std::size_t both_ends_writes{0};  // writes acknowledged by both ends
    Stage final_stage{Stage::prepare};
};

class Mirror {
public:
    explicit Mirror(Params p) : _p{p}, _rng{p.seed} {
        _att = {khold_test::attachment_id, khold_test::attachment_server, khold_test::generation,
                proto::AttachMode::rw};
        auto s = khold_test::layout(layout_epoch, volume_blocks, bs, stripe_unit, 1);
        auto t = s;
        t.volume_id = target_volume;
        source().layout = s;
        target().layout = t;
        publish(Stage::prepare);
        // The target starts as a mirror target (created that way); the
        // source starts plain and becomes a mirror source at epoch 2.
        target().layout.epoch = layout_epoch;
    }

    ~Mirror() { _inbox->close(); }
    Mirror(const Mirror&) = delete;
    Mirror(Mirror&&) = delete;
    auto operator=(const Mirror&) -> Mirror& = delete;
    auto operator=(Mirror&&) -> Mirror& = delete;

    auto run() -> Outcome {
        BOOST_TEST_MESSAGE("khold_mirror_sim seed " << _p.seed);
        BOOST_REQUIRE(krg::wait_until([&] {
            step();
            return source().committed(source().layout.epoch) &&
                   target().committed(target().layout.epoch);
        }));
        _guests.resize(_p.guests);
        _t0 = clock_type::now();
        std::optional<clock_type::time_point> end;
        std::optional<clock_type::time_point> fault_at;
        bool fault_done = false;
        const auto deadline = clock_type::now() + 60s;
        while (!end || clock_type::now() < *end) {
            BOOST_REQUIRE_MESSAGE(clock_type::now() < deadline,
                                  "seed " << _p.seed << ": the migration did not finish (stage "
                                          << static_cast<int>(_stage) << ")");
            step();
            for (std::size_t g = 0; g < _guests.size(); ++g) {
                if (!_guests[g].busy) {
                    start_op(g);
                }
            }
            advance();
            const auto now = clock_type::now();
            // Faults mid-copy: once a few chunks are across.
            if (_stage == Stage::copy && !fault_done && _copier && _copier->mark() >= 64) {
                fault_done = true;
                if (_p.fault == MirrorFault::source_failover) {
                    source().restart(source().leader_id() == 0 ? 1 : source().leader_id());
                } else if (_p.fault == MirrorFault::target_failover) {
                    target().restart(target().leader_id() == 0 ? 1 : target().leader_id());
                } else if (_p.fault == MirrorFault::stop_midway) {
                    _copier.reset();
                    publish(Stage::stop);
                }
            }
            if (_stage == Stage::cut_over && _p.fault == MirrorFault::cutover_leaders &&
                !fault_at) {
                // The controller's leader dies with the cut-over committed:
                // nothing is published for a while, both ends lose their
                // leaders, then the new controller leader republishes.
                fault_at = now;
                source().controller_up = false;
                target().controller_up = false;
                source().restart(source().leader_id() == 0 ? 1 : source().leader_id());
                target().restart(target().leader_id() == 0 ? 1 : target().leader_id());
            }
            if (fault_at && now - *fault_at > 300ms) {
                source().controller_up = true;
                target().controller_up = true;
            }
            if (!end && (_stage == Stage::cut_over || _stage == Stage::stop) && finished()) {
                end = now + _p.tail;
            }
        }
        drain();
        BOOST_REQUIRE_MESSAGE(krg::wait_until([&] {
                                  step();
                                  return serving().settled();
                              }),
                              "seed " << _p.seed << ": the serving end did not settle");
        final_reads();
        check();
        _out.final_stage = _stage;
        if (_copier) {
            _out.copier_chunks = _copier->stats().chunks;
            _out.copier_retries = _copier->stats().retries;
        } else {
            _out.copier_chunks = _copier_chunks;
        }
        return _out;
    }

private:
    // ── the controller ───────────────────────────────────────────────────

    auto source() -> Side& { return *_sides[0]; }
    auto target() -> Side& { return *_sides[1]; }
    auto side(End e) -> Side& { return *_sides[static_cast<std::size_t>(e)]; }
    auto serving() -> Side& { return _stage == Stage::stop ? source() : target(); }

    // Each end's layout for `s`, one epoch newer where it changes (what
    // Controller::wanted() publishes).
    auto publish(Stage s) -> void {
        _stage = s;
        for (const bool is_source : {true, false}) {
            auto& sd = is_source ? source() : target();
            auto l = sd.layout;
            l.flags &= ~(proto::layout_flags::mirror_source | proto::layout_flags::mirror_target);
            l.mirror = {};
            l.attachments = {_att};
            const auto peer = is_source ? target_volume : source_volume;
            switch (s) {
                case Stage::prepare:
                case Stage::mirror:
                case Stage::copy:
                    l.flags |= is_source ? proto::layout_flags::mirror_source
                                         : proto::layout_flags::mirror_target;
                    l.mirror = {proto::MirrorBackend::khold,
                                static_cast<proto::MirrorPhase>(static_cast<int>(s) + 1), peer};
                    break;
                case Stage::cut_over:
                    if (is_source) {
                        l.attachments.clear();
                    }
                    break;
                case Stage::stop:
                    if (!is_source) {
                        l.attachments.clear();
                    }
                    break;
            }
            if (l.flags != sd.layout.flags || l.mirror != sd.layout.mirror ||
                l.attachments != sd.layout.attachments) {
                ++l.epoch;
                BOOST_REQUIRE(proto::encode_volume_layout(l).has_value());
                sd.set_layout(l);
            }
        }
    }

    // The controller's tick: a stage moves on once both ends committed it.
    auto advance() -> void {
        const bool both =
            source().committed(source().layout.epoch) && target().committed(target().layout.epoch);
        switch (_stage) {
            case Stage::prepare:
                if (both && clock_type::now() - _t0 >= _p.pre_load) {
                    publish(Stage::mirror);
                }
                break;
            case Stage::mirror:
                if (both) {
                    publish(Stage::copy);
                }
                break;
            case Stage::copy:
                if (both && !_copier) {
                    start_copier();
                }
                if (_copier) {
                    const auto now = clock_type::now();
                    if (now >= _copier_turn) {
                        _copier->tick();
                        _copier_turn = now + _p.copy_pace;
                    }
                    if (_copier->done() && both) {
                        publish(Stage::cut_over);
                    }
                }
                break;
            case Stage::cut_over:
            case Stage::stop:
                break;
        }
    }

    // Both ends hold the final stage's layout.
    [[nodiscard]] auto finished() -> bool {
        return source().committed(source().layout.epoch) &&
               target().committed(target().layout.epoch);
    }

    auto start_copier() -> void {
        kh::CopierIo io;
        io.read = [this](std::uint64_t lba, std::uint32_t n, kh::CopierIo::ReadDone done) {
            call(End::source, proto::HoldV2Role::copier, proto::HoldV2Opcode::read, lba, n, {},
                 [done = std::move(done)](proto::HoldV2Status s, const proto::HoldV2Frame* f) {
                     if (s != proto::HoldV2Status::ok) {
                         done(std::nullopt);
                         return;
                     }
                     const auto& d = std::get<proto::BlockData>(f->payload);
                     done(Bytes{d.data.begin(), d.data.end()});
                 });
        };
        io.hydrate = [this](std::uint64_t lba, std::uint32_t n, Bytes data,
                            kh::CopierIo::WriteDone done) {
            call(End::target, proto::HoldV2Role::copier, proto::HoldV2Opcode::write, lba, n,
                 std::move(data),
                 [done = std::move(done)](proto::HoldV2Status s, const proto::HoldV2Frame*) {
                     done(s == proto::HoldV2Status::ok);
                 });
        };
        kh::CopierOptions o;
        o.chunk_blocks = static_cast<std::uint32_t>(unit_blocks);
        o.in_flight = 1;
        o.retry = 30ms;
        _copier =
            std::make_unique<kh::Copier>(volume_blocks, 0, std::move(io), o, nullptr, nullptr);
    }

    // ── sessions and calls ────────────────────────────────────────────────

    struct Session {
        kh::Gateway::SessionId id{0};
        std::uint64_t incarnation{0};
        bool open{false};
        bool hello_sent{false};
        clock_type::time_point hello_at{};
    };
    using Done = std::function<void(proto::HoldV2Status, const proto::HoldV2Frame*)>;
    struct Pending {
        Done done;
        clock_type::time_point sent{};
    };

    [[nodiscard]] auto header(End e, proto::HoldV2Role role, proto::HoldV2Opcode op) const
        -> proto::HoldV2Header {
        proto::HoldV2Header h;
        h.opcode = op;
        const auto& sd = *_sides[static_cast<std::size_t>(e)];
        h.volume_id = sd.layout.volume_id;
        h.epoch = sd.layout.epoch;  // the helm holds the controller's newest
        if (role == proto::HoldV2Role::initiator) {
            h.attachment_id = _att.attachment_id;
            h.generation = _att.generation;
        }
        return h;
    }

    // One attempt to end `e`'s believed leader: false when no session is
    // open there yet (it is being opened; try again shortly). Redirects
    // update the guess; every other answer goes to `done`.
    auto call(End e, proto::HoldV2Role role, proto::HoldV2Opcode op, std::uint64_t lba,
              std::uint32_t blocks, Bytes data, Done done) -> bool {
        auto& sd = side(e);
        auto& guess = _leader[static_cast<std::size_t>(e)];
        if (guess == 0) {
            guess = 1;
        }
        auto& m = sd.members[guess - 1];
        if (!m.gateway) {
            guess = guess % 2 + 1;
            done(proto::HoldV2Status::not_leader, nullptr);
            return false;
        }
        const auto peer = role == proto::HoldV2Role::copier ? copier_server : _att.server_id;
        auto& s = _sessions[{static_cast<int>(e), guess, static_cast<int>(role)}];
        const auto now = clock_type::now();
        if (s.incarnation != m.incarnation ||
            (s.hello_sent && !s.open && now - s.hello_at > attempt_timeout)) {
            s = Session{};
        }
        if (!s.open) {
            if (!s.hello_sent) {
                s.incarnation = m.incarnation;
                s.id = m.gateway->open_session(peer, responder(e, guess, m.incarnation, role));
                s.hello_sent = true;
                s.hello_at = now;
                auto h = header(e, role, proto::HoldV2Opcode::hello);
                auto bytes =
                    proto::encode_hold_v2_frame({.header = h, .payload = proto::HoldV2Hello{role}});
                BOOST_REQUIRE(bytes.has_value());
                (void)m.gateway->on_frame(s.id, *bytes);
            }
            done(proto::HoldV2Status::throttled, nullptr);  // "shortly"
            return false;
        }
        auto h = header(e, role, op);
        h.request_id = ++_request;
        h.lba = lba;
        h.blocks = blocks;
        h.group_id = khold_test::first_group_id;
        proto::HoldV2Payload payload = std::monostate{};
        Bytes crcs;
        if (op == proto::HoldV2Opcode::write) {
            crcs = crc_bytes(data);
            payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = data};
            if (role == proto::HoldV2Role::copier) {
                h.flags |= proto::hold_flags::hydrate;
            }
        }
        auto bytes = proto::encode_hold_v2_frame({.header = h, .payload = payload});
        BOOST_REQUIRE(bytes.has_value());
        _pending[h.request_id] = {std::move(done), now};
        (void)m.gateway->on_frame(s.id, *bytes);
        return true;
    }

    auto responder(End e, std::uint64_t member, std::uint64_t incarnation, proto::HoldV2Role role)
        -> kh::Gateway::Send {
        return [inbox = _inbox, this, e, member, incarnation, role](Bytes b) {
            inbox->post([this, e, member, incarnation, role, b = std::move(b)] {
                deliver(e, member, incarnation, role, b);
            });
        };
    }

    auto deliver(End e, std::uint64_t member, std::uint64_t incarnation, proto::HoldV2Role role,
                 const Bytes& frame) -> void {
        auto f = proto::decode_hold_v2_frame(frame);
        BOOST_REQUIRE(f.has_value());
        if (f->header.opcode == proto::HoldV2Opcode::hello_ok) {
            auto& s = _sessions[{static_cast<int>(e), member, static_cast<int>(role)}];
            if (s.incarnation == incarnation && s.hello_sent && !s.open) {
                if (f->header.status == proto::HoldV2Status::ok) {
                    s.open = true;
                } else {
                    s = Session{};  // HELLO again later
                }
            }
            return;
        }
        const auto it = _pending.find(f->header.request_id);
        if (it == _pending.end()) {
            return;  // given up on
        }
        auto p = std::move(it->second);
        _pending.erase(it);
        const auto status = f->header.status;
        if (status == proto::HoldV2Status::not_leader) {
            const auto* r = std::get_if<proto::HoldV2Redirect>(&f->payload);
            auto& guess = _leader[static_cast<std::size_t>(e)];
            guess = r != nullptr && r->leader_server != 0 ? r->leader_server : member % 2 + 1;
        }
        p.done(status, &*f);
    }

    // Unanswered attempts time out: their senders retry.
    auto expire() -> void {
        const auto now = clock_type::now();
        std::vector<Done> late;
        for (auto it = _pending.begin(); it != _pending.end();) {
            if (now - it->second.sent > attempt_timeout) {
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

    // ── guests ────────────────────────────────────────────────────────────

    struct Guest {
        bool busy{false};
        std::uint64_t op{0};
        Bytes data;
        std::array<bool, 2> acked{};
        std::array<bool, 2> in_flight{};
        clock_type::time_point retry_at{};
        bool sent_any{false};
        bool final_read{false};
    };

    // Where an initiator in the current stage sends: writes and reads.
    [[nodiscard]] auto write_ends() const -> std::vector<End> {
        switch (_stage) {
            case Stage::prepare:
            case Stage::stop:
                return {End::source};
            case Stage::mirror:
            case Stage::copy:
                return {End::source, End::target};
            case Stage::cut_over:
                return {End::target};
        }
        return {};
    }
    [[nodiscard]] auto read_end() const -> End {
        return _stage == Stage::cut_over ? End::target : End::source;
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
            // A block no other guest is writing (a resent write could
            // otherwise land after a newer one).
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
        const auto now = clock_type::now();
        for (std::size_t gi = 0; gi < _guests.size(); ++gi) {
            auto& g = _guests[gi];
            if (!g.busy) {
                continue;
            }
            auto& o = _ops.at(g.op);
            if (now - o.invoked > op_deadline) {
                o.maybe_applied = o.write && g.sent_any;
                finish(gi, false);
                continue;
            }
            const auto ends = o.write ? write_ends() : std::vector<End>{read_end()};
            if (std::ranges::all_of(ends, [&](End e) { return g.acked[static_cast<int>(e)]; })) {
                if (o.write && ends.size() == 2) {
                    ++_out.both_ends_writes;
                }
                finish(gi, true);
                continue;
            }
            if (now < g.retry_at) {
                continue;
            }
            for (const auto e : ends) {
                const auto i = static_cast<std::size_t>(e);
                if (g.acked[i] || g.in_flight[i]) {
                    continue;
                }
                g.in_flight[i] = true;
                const auto op_id = g.op;
                const bool sent =
                    call(e, proto::HoldV2Role::initiator,
                         o.write ? proto::HoldV2Opcode::write : proto::HoldV2Opcode::read, o.lba,
                         static_cast<std::uint32_t>(o.blocks), o.write ? g.data : Bytes{},
                         [this, gi, op_id, i](proto::HoldV2Status s, const proto::HoldV2Frame* f) {
                             answered(gi, op_id, i, s, f);
                         });
                g.sent_any = g.sent_any || sent;
            }
        }
    }

    auto answered(std::size_t gi, std::uint64_t op_id, std::size_t end, proto::HoldV2Status s,
                  const proto::HoldV2Frame* f) -> void {
        auto& g = _guests[gi];
        if (!g.busy || g.op != op_id) {
            return;
        }
        g.in_flight[end] = false;
        auto& o = _ops.at(op_id);
        if (s == proto::HoldV2Status::ok) {
            g.acked[end] = true;
            if (!o.write && f != nullptr) {
                const auto& d = std::get<proto::BlockData>(f->payload);
                o.got.clear();
                for (std::uint64_t b = 0; b < o.blocks; ++b) {
                    const auto block = d.data.subspan(b * bs, bs);
                    BOOST_REQUIRE(ak::crc32c::of(block) == crc_at(d.crcs, b));
                    o.got.push_back(writer_of(block, o.lba + b));
                }
            }
            return;
        }
        switch (s) {
            case proto::HoldV2Status::not_leader:
            case proto::HoldV2Status::stale_epoch:
            case proto::HoldV2Status::repairing:
            case proto::HoldV2Status::throttled:
            case proto::HoldV2Status::io_suspended:
            case proto::HoldV2Status::unknown_group:
                g.retry_at = clock_type::now() + 20ms;
                return;
            case proto::HoldV2Status::fenced:
                // An end that dropped this attachment: the helm moves the
                // guest on (stop or cut-over) and the next turn resends
                // where it belongs.
                g.retry_at = clock_type::now() + 20ms;
                return;
            default:
                BOOST_ERROR("seed " << _p.seed << ": op " << op_id << " failed with status "
                                    << static_cast<int>(s));
                finish(gi, false);
        }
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
        BOOST_REQUIRE(krg::wait_until(
            [&] {
                step();
                return std::ranges::none_of(_guests, [](const Guest& g) { return g.busy; });
            },
            op_deadline + 2s));
    }

    auto final_reads() -> void {
        for (std::uint64_t lba = 0; lba < volume_blocks; lba += op_blocks) {
            start_op(0, lba);
            drain();
        }
    }

    auto check() -> void {
        LinearizabilityChecker checker;
        for (const auto& [_, op] : _ops) {
            checker.add(op);
        }
        const auto bad = checker.check();
        BOOST_REQUIRE_MESSAGE(!bad, "seed " << _p.seed << ": " << bad.value_or(""));
        // Exactly one end serves (Requirement 15.5): it names the
        // attachment and no mirror; the other names no attachment.
        auto& on = serving();
        auto& off = _stage == Stage::stop ? target() : source();
        const auto mirror = proto::layout_flags::mirror_source | proto::layout_flags::mirror_target;
        for (const auto id : present) {
            const auto l = on.group(id)->layout();
            BOOST_REQUIRE(l.has_value());
            BOOST_CHECK_EQUAL(l->epoch, on.layout.epoch);
            BOOST_CHECK_EQUAL(l->flags & mirror, 0U);
            BOOST_CHECK_EQUAL(l->attachments.size(), 1U);
        }
        BOOST_CHECK(krg::wait_until([&] {
            step();
            return off.committed(off.layout.epoch);
        }));
        const auto l = off.group(off.leader_id())->layout();
        BOOST_REQUIRE(l.has_value());
        BOOST_CHECK(l->attachments.empty());
    }

    auto step() -> void {
        for (auto& s : _sides) {
            s->tick();
        }
        _inbox->run();
        expire();
        tick_guests();
        std::this_thread::sleep_for(2ms);
    }

    Params _p;
    std::mt19937_64 _rng;
    std::shared_ptr<Inbox> _inbox{std::make_shared<Inbox>()};
    std::array<std::unique_ptr<Side>, 2> _sides{std::make_unique<Side>(_inbox),
                                                std::make_unique<Side>(_inbox)};
    proto::VolumeAttachment _att;
    Stage _stage{Stage::prepare};
    std::unique_ptr<kh::Copier> _copier;
    std::uint64_t _copier_chunks{0};
    clock_type::time_point _copier_turn{};
    clock_type::time_point _t0{};
    std::array<std::uint64_t, 2> _leader{};
    std::map<std::tuple<int, std::uint64_t, int>, Session> _sessions;
    std::map<std::uint64_t, Pending> _pending;
    std::uint64_t _request{0};
    std::vector<Guest> _guests;
    std::map<std::uint64_t, Op> _ops;
    std::map<std::uint64_t, std::size_t> _per_block;
    std::uint64_t _next_op{1};
    Outcome _out;
};

auto params(std::uint64_t seed, MirrorFault f) -> Params {
    Params p;
    p.seed = seed;
    p.fault = f;
    return p;
}

}  // namespace

BOOST_AUTO_TEST_CASE(mirror_migration_under_load, *boost::unit_test::timeout(120)) {
    Mirror m{params(1, MirrorFault::none)};
    const auto out = m.run();
    BOOST_CHECK(out.final_stage == Stage::cut_over);
    BOOST_CHECK_GT(out.copier_chunks, 0U);
    BOOST_CHECK_GT(out.both_ends_writes, 0U);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(mirror_source_failover, *boost::unit_test::timeout(120)) {
    // Source failover as for its backend; the copy resumes (its chunk
    // reads retry against the new leader).
    Mirror m{params(2, MirrorFault::source_failover)};
    const auto out = m.run();
    BOOST_CHECK(out.final_stage == Stage::cut_over);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(mirror_target_failover, *boost::unit_test::timeout(120)) {
    // Target failover; the copy resumes from where it was (hydrates
    // retry against the new leader) and the guest's mirrored writes wait
    // for both ends.
    Mirror m{params(3, MirrorFault::target_failover)};
    const auto out = m.run();
    BOOST_CHECK(out.final_stage == Stage::cut_over);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}

BOOST_AUTO_TEST_CASE(mirror_cutover_leader_change, *boost::unit_test::timeout(120)) {
    // Cut-over is one committed state: with both ends' leaders and the
    // controller gone at that moment, the republished layouts still
    // leave exactly one end serving and no acknowledged write lost.
    Mirror m{params(4, MirrorFault::cutover_leaders)};
    const auto out = m.run();
    BOOST_CHECK(out.final_stage == Stage::cut_over);
}

BOOST_AUTO_TEST_CASE(mirror_stopped_midway, *boost::unit_test::timeout(120)) {
    // Stopped mid-copy (Requirement 15.5): the source alone serves.
    Mirror m{params(5, MirrorFault::stop_midway)};
    const auto out = m.run();
    BOOST_CHECK(out.final_stage == Stage::stop);
    BOOST_CHECK_GT(out.acked_writes, 20U);
}
