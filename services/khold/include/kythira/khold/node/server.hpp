// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A khold node's stripe groups (.kiro/specs/khold-block-service/ task 13;
// design "Layouts, authority and fencing", "Gateway and the co-located
// path"; Requirements 2.2, 6.3, 14.1).
//
// `Server` hosts every stripe group the controller's layouts place on
// this server, as one multi_raft host, and does for them what the task 8
// simulator's front did by hand:
//
//   - Layouts. Verified layouts (LayoutInbox, signed for this server)
//     arrive through accept_layout(). A group this server is a member of
//     and does not yet host is created (below); the leader of each hosted
//     group proposes the newest layout into the group's log until the
//     group has applied it; a hosted group the newest layout no longer
//     names is retired once its own configuration no longer lists this
//     server, or the group's leader says its configuration does not
//     (asked every `probe_retry`: a removed member hears nothing more).
//   - Creating a replica. The block store goes on the layout's drive, the
//     Raft log through `log_factory`, and the log is seeded with a
//     snapshot at `seed_index` whose configuration comes from the layout's
//     members: data and witness members vote, the witness is a witness,
//     learners learn. Every member creating the group from the same
//     members writes the same seed. A member that finds the group already
//     running (a peer `established`, or founded from other members) joins
//     as a learner in its own eyes instead, and the leader's membership
//     driver brings it in (RaftLocalGroup::drive_membership). Before
//     deciding, it probes every other member (peer_wire.hpp) and founds the
//     group only when every one answered and none is past the seed or
//     seeded from other members; while some cannot answer or know a newer
//     layout, it waits. A seed record written last marks a replica whose
//     creation finished, so a restart opens it rather than seeding again.
//   - Opening a replica (every start): the store, then the log entries
//     past the store's apply mark recorded suspect
//     (StripeGroup::recover_suspect), then the node.
//   - Peers. PeerCopy asks the other data members for a range's content
//     (a member answers only in the leader's term once it has applied the
//     leader's last index); members relay their suspect ranges to the
//     leader every `suspect_interval`.
//   - Reports. Group faults as RaftLocalGroup raises them, a GroupStatus
//     of every hosted group every `status_interval`, and the drives'
//     capacity (allocated, reserved, replicas) as often.
//   - Scrub: one ScrubScheduler per drive, paced by this node (task 12).
//   - Snapshot ops (task 27d): a verified VolumeOp (accept_volume_op)
//     goes to every hosted group of its volume this server leads
//     (snapshot_prepare, commit, abort; RaftLocalGroup::prepare_cut), and
//     one `op_outcome` per op reports how they answered: `ok` only if all
//     did, `detail` a bitmask of the volume's group indices (bit g =
//     layout group g) that answered `ok`, so the controller (task 27f)
//     can tell which groups' leaders it reached and which of them a
//     partial failure left done. An op is executed at most once; a
//     resent op gets its outcome again.
//   - Snapshot upload (task 27e): snapshot_upload starts one uploader
//     thread per led group of the volume holding the cut (ServerOptions::
//     upload, normally upload_column()), reports snapshot_progress while
//     they run, and once a group's part is stored proposes its
//     cut_done(ok, part) (RaftLocalGroup::complete_cut); the op answers
//     `ok` when every one committed. A group whose leadership moves stops
//     its uploader and answers `stale_epoch`: the controller sends the
//     upload to the new leader, which starts the column again. A group
//     that already ended the cut with its part (its base is the cut)
//     answers `ok` at once, and an upload of a cut the group is already
//     uploading joins it, so the controller can resend an upload to
//     every leader after a partial failure.
//
// Threading: one driving thread owns the groups, the gateway and every
// table here. Everything else (peer requests, gateway sessions, layouts)
// reaches it through post(), whose work runs in order.
//
// The multi_raft host's definitions (raft/multi_raft_impl.hpp) come from
// the composition root that instantiates Server, as the module boundary
// requires.

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>
#include <kythira/khold/forward_group.hpp>
#include <kythira/khold/gateway.hpp>
#include <kythira/khold/v1_translator.hpp>
#include <kythira/khold/group_command.hpp>
#include <kythira/khold/local_group.hpp>
#include <kythira/khold/node_id.hpp>
#include <kythira/khold/node/column_upload.hpp>
#include <kythira/khold/node/peer_wire.hpp>
#include <kythira/khold/scrub.hpp>
#include <kythira/khold/stripe_group.hpp>

#include <proto/report.hpp>
#include <proto/volume_op.hpp>
#include <proto/volume_layout.hpp>

#include <raft/append_sink.hpp>
#include <raft/multi_raft.hpp>
#include <raft/service_module.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::khold::node {

// How a node reaches another member: `send` delivers `request` to the
// server `to` names (its endpoint) and calls `done` once, on any thread,
// with the answer or nullopt when it could not get one.
class PeerLink {
public:
    PeerLink() = default;
    PeerLink(const PeerLink&) = delete;
    PeerLink(PeerLink&&) = delete;
    auto operator=(const PeerLink&) -> PeerLink& = delete;
    auto operator=(PeerLink&&) -> PeerLink& = delete;
    virtual ~PeerLink() = default;

    using Done = std::function<void(std::optional<std::vector<std::byte>>)>;
    virtual auto send(const proto::LayoutMember& to, std::vector<std::byte> request, Done done)
        -> void = 0;
};

// The seed every founding member writes: a snapshot at this index and term
// holding the group's first configuration.
inline constexpr std::uint64_t seed_index = 10;
inline constexpr std::uint64_t seed_term = 1;

// Who the layout makes members of a group, in a form that two members
// compare to know they would seed the same configuration.
[[nodiscard]] inline auto members_digest(const proto::StripeGroup& g) -> std::uint64_t {
    // FNV-1a over (server id, kind) in the layout's (ascending) order.
    std::uint64_t h = 1469598103934665603ULL;
    auto mix = [&h](std::uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            h ^= (v >> (8 * i)) & 0xFFU;
            h *= 1099511628211ULL;
        }
    };
    for (const auto& m : g.members) {
        mix(m.server_id);
        mix(static_cast<std::uint64_t>(m.kind));
    }
    return h == 0 ? 1 : h;
}

[[nodiscard]] inline auto group_dir_name(std::uint64_t group) -> std::string {
    std::array<char, 24> buf{};
    std::snprintf(buf.data(), buf.size(), "g%016llx", static_cast<unsigned long long>(group));
    return buf.data();
}

template<typename LogEngine> struct ServerOptions {
    std::uint64_t server_id{0};
    // Block stores live in drives[member.drive]/g<group>.
    std::vector<std::filesystem::path> drives;
    // Where seed records live (one small file per group).
    std::filesystem::path state_dir;
    std::shared_ptr<FileLayer> files;
    // The Raft log of a group, created empty or opened as it was left.
    std::function<LogEngine(std::uint64_t group)> log_factory;
    // Deletes a retired group's log.
    std::function<void(std::uint64_t group)> log_remove;
    std::shared_ptr<PeerLink> peers;
    // The groups' ids inside the multi_raft host (khold's module space).
    service_node::group_space space{
        service_node::group_space::composite(service_node::module_numbers::khold)};

    RaftLocalGroupOptions group;
    // Rebuild and region copy across every group this server hosts, bytes
    // per second (Requirement 10.3's per-server limit; rebuild_pacing.hpp).
    // 0 leaves only each group's own pace. Ignored when `group` already
    // carries a budget.
    std::uint64_t server_rebuild_rate{std::uint64_t{400} << 20U};
    GatewayOptions gateway;
    // KYTHIRA_KHOLD_ROLES (Requirement 14.1). Without `data` the server
    // hosts no replica whatever a layout says; with `gateway` and a
    // `forward` transport it serves, for every volume whose layout names
    // it as a gateway, the groups it does not host by forwarding parts to
    // their leaders (forward_group.hpp, task 14).
    bool data_role{true};
    bool gateway_role{true};
    Forward forward;
    ForwardOptions forward_options;
    V1Options v1;
    std::optional<ScrubOptions> scrub{ScrubOptions{}};
    std::size_t window_limit{std::size_t{256} << 20U};
    // Every report the node makes (ReportOutbox::put in the daemon). Runs
    // on the driving thread.
    std::function<void(proto::ReportBody)> report;
    // Snapshot uploads (task 27e): runs one group's column upload, on the
    // uploader's own thread, against store `store_id` (one the daemon is
    // configured with; it sets the job's key prefix), normally through
    // upload_column(). Without it snapshot_upload answers `unsupported`.
    std::function<std::expected<UploadResult, UploadError>(
        std::uint32_t store_id, ColumnUploadJob job, const ReadFrozen& read,
        const std::function<void(const UploadProgress&)>& progress, std::stop_token stop)>
        upload;
    // How often a running upload reports snapshot_progress.
    std::chrono::milliseconds progress_interval{std::chrono::milliseconds{1000}};

    std::chrono::milliseconds turn{std::chrono::milliseconds{2}};
    std::chrono::milliseconds layout_retry{std::chrono::milliseconds{300}};
    std::chrono::milliseconds probe_retry{std::chrono::milliseconds{500}};
    std::chrono::milliseconds suspect_interval{std::chrono::milliseconds{200}};
    std::chrono::milliseconds status_interval{std::chrono::milliseconds{1000}};
    std::chrono::milliseconds copy_wait{std::chrono::milliseconds{300}};
    std::chrono::milliseconds propose_timeout{std::chrono::milliseconds{1000}};
    // How long a clone cut's prepare holds acknowledgements for its commit
    // (antikythera's CloneVolume carries no timeout; SnapshotPrepare does).
    std::chrono::milliseconds clone_cut_timeout{std::chrono::milliseconds{100}};
};

// The counters /metrics shows.
struct ServerStats {
    std::uint64_t layouts{0};
    std::uint64_t groups{0};
    std::uint64_t leading{0};
    std::uint64_t founded{0};
    std::uint64_t joined{0};
    std::uint64_t opened{0};
    std::uint64_t retired{0};
    std::uint64_t create_failures{0};
    std::uint64_t peer_requests{0};
    std::uint64_t copies_served{0};
    std::uint64_t cut_reads_served{0};  // read_cut answers with a chunk (task 28c)
    std::uint64_t cut_reads_sent{0};
    std::uint64_t scrub_found{0};
    std::uint64_t sessions{0};
    std::uint64_t store_failed{0};
    std::uint64_t forward_groups{0};
    std::uint64_t forwarded{0};
    std::uint64_t forward_redirects{0};
    std::uint64_t forward_failovers{0};
    std::uint64_t forward_gave_up{0};
};

// `Types` are multi_raft host types whose persistence engine is
// append_sink_persistence<LogEngine, StripeGroupSink<...>> and whose state
// machine is StripeGroupStateMachine.
template<typename Types> class Server {
public:
    using raft_host = kythira::multi_raft<Types, std::string, std::uint64_t>;
    using raft_config = kythira::multi_raft_config<Types, std::string, std::uint64_t>;
    using node_type =
        std::remove_pointer_t<decltype(std::declval<raft_host&>().group_node(std::uint64_t{}))>;
    using node_id = typename Types::node_id_type;
    using engine_type = typename Types::persistence_engine_type;
    using log_engine = typename engine_type::engine_type;
    using sink_type = typename engine_type::sink_type;
    using options_type = ServerOptions<log_engine>;
    using clock = std::chrono::steady_clock;
    using Layout = std::pair<proto::VolumeLayout, std::vector<std::byte>>;

    // `base` carries the node id, the transport and the Raft tuning; the
    // server fills in storage and state machines. Groups must not hibernate
    // (leases and leader duties tick), nor split or merge.
    Server(raft_config base, options_type options) : _o{std::move(options)} {
        if (!_o.group.server_budget && _o.server_rebuild_rate != 0) {
            // One chunk of burst: a server idle for a while starts its next
            // rebuild at once, then keeps to the rate.
            _o.group.server_budget = std::make_shared<RebuildBudget>(_o.server_rebuild_rate,
                                                                     _o.group.rebuild_chunk_bytes);
        }
        base.store_factory = [this](const std::uint64_t&) { return take_opening(); };
        base.state_machine_factory = [this](const std::uint64_t&) {
            return StripeGroupStateMachine{_opening_group};
        };
        base.hibernation = kythira::hibernation_mode::off;
        base.automatic_split_merge_enabled = false;
        _host = std::make_unique<raft_host>(std::move(base));
        _gateway = std::make_unique<Gateway>(_o.gateway);
    }

    Server(const Server&) = delete;
    Server(Server&&) = delete;
    auto operator=(const Server&) -> Server& = delete;
    auto operator=(Server&&) -> Server& = delete;
    ~Server() { stop(); }

    auto start() -> void {
        if (_running.exchange(true)) {
            return;
        }
        _host->start();
        _thread = std::thread([this] { run(); });
    }

    auto stop() -> void {
        if (!_running.exchange(false)) {
            return;
        }
        if (_thread.joinable()) {
            _thread.join();
        }
        _inbox->close();
        _uploads.clear();  // stops and joins the uploaders
        for (const auto& [id, f] : _forwards) {
            _gateway->remove_group(id);
        }
        _forwards.clear();
        for (auto& [id, h] : _hosted) {
            _gateway->remove_group(id);
            h.local.reset();
        }
        _host->stop();
        _hosted.clear();
    }

    // Runs `fn` on the driving thread, in order with everything else
    // posted. Dropped once the server stops.
    auto post(std::function<void()> fn) -> void { _inbox->post(std::move(fn)); }

    // A layout this server's inbox accepted (signature, server, epoch).
    auto accept_layout(proto::VolumeLayout l, std::vector<std::byte> frame) -> void {
        post([this, l = std::move(l), frame = std::move(frame)]() mutable {
            on_layout(std::move(l), std::move(frame));
        });
    }

    // A VolumeOp addressed to this server whose signature the caller
    // verified (the daemon's op inbox, as for layouts).
    auto accept_volume_op(proto::VolumeOp op) -> void {
        post([this, op = std::move(op)]() mutable { on_volume_op(std::move(op)); });
    }

    // A request from peer server `from` (TLS identity checked by the
    // transport); `done` gets the answer bytes, on the driving thread.
    auto peer_request(std::uint64_t from, std::vector<std::byte> bytes,
                      std::function<void(std::vector<std::byte>)> done) -> void {
        post([this, from, bytes = std::move(bytes), done = std::move(done)]() mutable {
            serve_peer(from, bytes, std::move(done));
        });
    }

    // Hold wire sessions (hold_listener.hpp), from any thread; the work runs
    // on the driving thread in the order each connection posts it.
    // `peer_server` is the server the connection's certificate names (0:
    // none). `fail` closes the connection when a frame is refused. The
    // first frame's version decides what the connection is: a version 2
    // session on the gateway, or (gateway role only) a version 1
    // initiator served by translation (v1_translator.hpp, task 14).
    auto session_open(std::uint64_t conn, std::uint64_t peer_server, Gateway::Send send) -> void {
        post([this, conn, peer_server, send = std::move(send)]() mutable {
            _sessions[conn] = Connection{peer_server, std::move(send), std::nullopt, nullptr};
        });
    }
    auto session_frame(std::uint64_t conn, std::vector<std::byte> frame, std::function<void()> fail)
        -> void {
        post([this, conn, frame = std::move(frame), fail = std::move(fail)] {
            const auto it = _sessions.find(conn);
            if (it == _sessions.end() || !connection_frame(it->second, frame)) {
                fail();
            }
        });
    }
    auto session_close(std::uint64_t conn) -> void {
        post([this, conn] {
            if (const auto it = _sessions.find(conn); it != _sessions.end()) {
                if (it->second.v2) {
                    _gateway->close_session(*it->second.v2);
                }
                _sessions.erase(it);
            }
        });
    }

    // Driving thread only: the gateway, for the hold v2 listener's
    // sessions (posted).
    [[nodiscard]] auto gateway() -> Gateway& { return *_gateway; }

    // Whether Raft and peer traffic from `server` may be accepted: it is a
    // member of some group this node hosts or is creating. Any thread.
    [[nodiscard]] auto allowed_peer(std::uint64_t server) const -> bool {
        const std::lock_guard lock{_peers_mu};
        return _allowed.contains(server);
    }

    // The member entry the newest layout gives `server`, for addressing.
    // Any thread.
    [[nodiscard]] auto peer_member(std::uint64_t server) const
        -> std::optional<proto::LayoutMember> {
        const std::lock_guard lock{_peers_mu};
        const auto it = _addresses.find(server);
        return it == _addresses.end() ? std::nullopt : std::optional{it->second};
    }

    [[nodiscard]] auto stats() const -> ServerStats {
        const std::lock_guard lock{_stats_mu};
        return _stats;
    }

    [[nodiscard]] auto healthy() const -> bool { return _running.load() && !_stalled.load(); }

    // Tests: the hosted group's pieces (driving thread, or quiescent).
    [[nodiscard]] auto raft() -> raft_host& { return *_host; }
    [[nodiscard]] auto local(std::uint64_t group) -> std::shared_ptr<RaftLocalGroup<node_type>> {
        const auto it = _hosted.find(group);
        return it == _hosted.end() ? nullptr : it->second.local;
    }
    [[nodiscard]] auto hosted_groups() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        for (const auto& [id, h] : _hosted) {
            out.push_back(id);
        }
        return out;
    }

private:
    // The work queue the driving thread drains; a closed inbox drops work
    // posted after the server stopped (Raft callbacks may still fire).
    // Posting wakes the driving thread, so a request does not wait out the
    // rest of a turn's pause before it is handled.
    struct Inbox {
        std::mutex mu;
        std::condition_variable ready;
        std::deque<std::function<void()>> work;
        bool closed{false};
        auto post(std::function<void()> fn) -> void {
            {
                const std::lock_guard lock{mu};
                if (closed) {
                    return;
                }
                work.push_back(std::move(fn));
            }
            ready.notify_one();
        }
        // Waits up to `pause` for work; returns at once if some is queued.
        auto wait(std::chrono::steady_clock::duration pause) -> void {
            std::unique_lock lock{mu};
            ready.wait_for(lock, pause, [this] { return closed || !work.empty(); });
        }
        auto take() -> std::deque<std::function<void()>> {
            std::deque<std::function<void()>> out;
            const std::lock_guard lock{mu};
            out.swap(work);
            return out;
        }
        auto close() -> void {
            std::deque<std::function<void()>> dropped;
            {
                const std::lock_guard lock{mu};
                closed = true;
                dropped.swap(work);
            }
            ready.notify_all();
        }
    };

    struct Hosted {
        std::uint64_t volume{0};
        proto::MemberKind kind{proto::MemberKind::data};
        std::uint8_t drive{0};
        std::shared_ptr<StripeGroup> group;
        std::shared_ptr<RaftLocalGroup<node_type>> local;
        clock::time_point next_layout{};
        clock::time_point next_check{};  // dropped: when to ask the leader again
        bool dropped{false};             // the newest layout no longer names us
        std::uint64_t reported_fail{0};  // store failure reported
        SourceFetch fetch;               // the group's source, for uploads (task 28)
    };

    // A group being created: probing its peers.
    struct Creating {
        std::uint64_t volume{0};
        std::uint64_t epoch{0};
        std::uint64_t digest{0};
        clock::time_point next_probe{};
        std::uint64_t round{0};
        std::map<std::uint64_t, std::optional<ProbeAnswer>> answers;  // by server
        std::size_t outstanding{0};
    };

    struct WaitingCopy {
        CopyRequest req;
        clock::time_point deadline;
        std::function<void(std::vector<std::byte>)> done;
    };

    struct SeedRecord {
        std::uint64_t epoch{0};
        std::uint64_t digest{0};
        bool founder{false};
    };

    // An op's outcome while its groups answer, and after (resends).
    struct OpRecord {
        proto::OpOutcome outcome;  // detail: the groups that answered ok
        std::size_t outstanding{0};
        bool done{false};
    };

    // ── the driving loop ────────────────────────────────────────────────────

    auto run() -> void {
        while (_running.load()) {
            const auto started = clock::now();
            for (auto& fn : _inbox->take()) {
                fn();
            }
            turn();
            // The Raft host last: what this pass proposed goes on the wire
            // now (the send phase flushes it), not a pause later.
            _host->tick();
            _stalled.store(clock::now() - started > std::chrono::seconds{5});
            _inbox->wait(_o.turn);
        }
    }

    auto turn() -> void {
        const auto now = clock::now();
        for (auto& [id, c] : _creating) {
            probe_if_due(id, c, now);
        }
        std::vector<std::uint64_t> retire;
        std::uint64_t leading = 0;
        for (auto& [id, h] : _hosted) {
            h.local->tick();
            auto* n = _host->group_node(_o.space.to_host(id));
            if (n == nullptr) {
                continue;
            }
            if (h.local->leadership().leading) {
                ++leading;
                propose_layout(id, h, *n, now);
            }
            if (h.local->store_failed() && h.reported_fail == 0) {
                h.reported_fail = 1;
                bump(&ServerStats::store_failed);
            }
            if (h.dropped && removed(*n)) {
                retire.push_back(id);
            } else if (h.dropped && now >= h.next_check) {
                h.next_check = now + _o.probe_retry;
                ask_leader(id, h);
            }
        }
        for (const auto id : retire) {
            retire_group(id);
        }
        _gateway->tick();
        for (auto& [conn, c] : _sessions) {
            if (c.v1) {
                c.v1->tick();
            }
        }
        serve_waiting_copies(now);
        watch_uploads(now);
        if (now >= _next_suspect) {
            _next_suspect = now + _o.suspect_interval;
            relay_suspect();
        }
        if (now >= _next_status) {
            _next_status = now + _o.status_interval;
            report_status();
        }
        scrub_step(now);
        {
            const std::lock_guard lock{_stats_mu};
            _stats.groups = _hosted.size();
            _stats.leading = leading;
            _stats.sessions = _gateway->session_count();
            _stats.forward_groups = _forwards.size();
            _stats.forwarded = _forward_stats->forwarded;
            _stats.forward_redirects = _forward_stats->redirects;
            _stats.forward_failovers = _forward_stats->failovers;
            _stats.forward_gave_up = _forward_stats->gave_up;
        }
    }

    auto bump(std::uint64_t ServerStats::* field) -> void {
        const std::lock_guard lock{_stats_mu};
        ++(_stats.*field);
    }

    // A listener connection: a version 2 gateway session or a version 1
    // translator, made on its first frame.
    struct Connection {
        std::uint64_t peer{0};
        Gateway::Send send;
        std::optional<Gateway::SessionId> v2;
        std::unique_ptr<V1Translator> v1;
    };

    auto connection_frame(Connection& c, std::span<const std::byte> frame) -> bool {
        constexpr std::size_t version_at = 4;
        if (frame.size() <= version_at) {
            return false;
        }
        const bool v1 = std::to_integer<std::uint8_t>(frame[version_at]) == proto::hold_version;
        if (!c.v2 && !c.v1) {
            if (v1) {
                if (!_o.gateway_role) {
                    return false;
                }
                c.v1 = std::make_unique<V1Translator>(
                    *_gateway, c.peer, c.send,
                    [this](std::uint64_t volume) { return _gateway->volume_layout(volume); },
                    _o.v1);
            } else {
                c.v2 = _gateway->open_session(c.peer, c.send);
            }
        }
        if (v1 != static_cast<bool>(c.v1)) {
            return false;  // one version per connection
        }
        return c.v1 ? c.v1->on_frame(frame) : _gateway->on_frame(*c.v2, frame).has_value();
    }

    // ── layouts ─────────────────────────────────────────────────────────────

    // ── snapshot ops ────────────────────────────────────────────────────────

    static constexpr std::size_t max_op_records = 256;

    [[nodiscard]] static auto op_status(CutStatus s) -> proto::OpStatus {
        switch (s) {
            case CutStatus::ok:
                return proto::OpStatus::ok;
            case CutStatus::not_leader:
                return proto::OpStatus::stale_epoch;
            case CutStatus::busy:
                return proto::OpStatus::unsupported;
            case CutStatus::failed:
                return proto::OpStatus::timed_out;
        }
        return proto::OpStatus::io_error;
    }

    auto send_outcome(const proto::OpOutcome& o) -> void {
        if (_o.report) {
            _o.report(proto::ReportBody{o});
        }
    }

    // One group's answer to op `op_id` (`bit`: the group's index bit): the
    // first refusal decides the status, and every `ok` sets its bit.
    auto op_answered(std::uint64_t op_id, std::uint64_t bit, CutStatus s) -> void {
        op_answered(op_id, bit, op_status(s));
    }
    auto op_answered(std::uint64_t op_id, std::uint64_t bit, proto::OpStatus s) -> void {
        const auto it = _ops.find(op_id);
        if (it == _ops.end() || it->second.done) {
            return;
        }
        auto& rec = it->second;
        if (s == proto::OpStatus::ok) {
            rec.outcome.detail |= bit;
        } else if (rec.outcome.status == proto::OpStatus::ok) {
            rec.outcome.status = s;
        }
        if (--rec.outstanding == 0) {
            rec.done = true;
            send_outcome(rec.outcome);
        }
    }

    auto on_volume_op(proto::VolumeOp op) -> void {
        if (op.server_id != _o.server_id) {
            return;
        }
        if (const auto it = _ops.find(op.op_id); it != _ops.end()) {
            if (it->second.done) {
                send_outcome(it->second.outcome);  // the controller resends freely
            }
            return;
        }
        const auto kind = proto::volume_op_kind(op.args);
        proto::OpOutcome out{.volume_id = op.volume_id,
                             .op_id = op.op_id,
                             .epoch = op.epoch,
                             .detail = 0,
                             .kind = kind,
                             .status = proto::OpStatus::ok,
                             .slot = 0};
        std::vector<std::pair<std::uint64_t, std::shared_ptr<RaftLocalGroup<node_type>>>> led;
        bool known = false;
        bool stale = false;
        for (auto& [id, h] : _hosted) {
            if (h.volume != op.volume_id) {
                continue;
            }
            known = true;
            stale = stale || h.group->layout_epoch() > op.epoch;
            if (h.local->leadership().leading) {
                led.emplace_back(group_bit(id, h), h.local);
            }
        }
        const auto finish = [&](proto::OpStatus st) {
            out.status = st;
            remember(op.op_id, OpRecord{out, 0, true});
            send_outcome(out);
        };
        if (!known) {
            finish(proto::OpStatus::unknown_volume);
            return;
        }
        if (stale) {
            finish(proto::OpStatus::stale_epoch);  // the volume moved on
            return;
        }
        if (const auto* u = std::get_if<proto::SnapshotUpload>(&op.args)) {
            if (!_o.upload) {
                finish(proto::OpStatus::unsupported);
                return;
            }
            // Per led group: done already (its base is the cut), joining
            // the upload of the cut it runs, refused, or a new uploader.
            std::vector<std::pair<std::uint64_t, ColumnUploadJob>> jobs;
            std::vector<std::uint64_t> joins;
            bool any = false;
            for (auto& [id, h] : _hosted) {
                if (h.volume != op.volume_id || !h.local->leadership().leading) {
                    continue;
                }
                any = true;
                const auto bit = group_bit(id, h);
                if (h.group->cut_base().cut_id == u->cut_id) {
                    out.detail |= bit;
                    continue;
                }
                if (const auto up = _uploads.find(id); up != _uploads.end()) {
                    if (up->second.cut == u->cut_id) {
                        joins.push_back(id);
                    } else if (out.status == proto::OpStatus::ok) {
                        out.status = proto::OpStatus::unsupported;  // one upload per group
                    }
                    continue;
                }
                auto job = upload_job(id, h, *u);
                if (!job) {
                    if (out.status == proto::OpStatus::ok) {
                        out.status = proto::OpStatus::unknown_cut;
                    }
                    continue;
                }
                jobs.emplace_back(id, std::move(*job));
            }
            if (!any) {
                finish(proto::OpStatus::stale_epoch);  // leads none of them now
                return;
            }
            if (jobs.empty() && joins.empty()) {
                finish(out.status);
                return;
            }
            remember(op.op_id, OpRecord{out, jobs.size() + joins.size(), false});
            for (const auto id : joins) {
                _uploads.at(id).joined.push_back(op.op_id);
            }
            for (auto& [id, job] : jobs) {
                start_upload(op.op_id, id, u->store_id, std::move(job));
            }
            return;
        }
        if (kind != proto::VolumeOpKind::snapshot_prepare &&
            kind != proto::VolumeOpKind::snapshot_commit &&
            kind != proto::VolumeOpKind::snapshot_abort && kind != proto::VolumeOpKind::clone) {
            finish(proto::OpStatus::unsupported);
            return;
        }
        if (led.empty()) {
            finish(proto::OpStatus::stale_epoch);  // leads none of them now
            return;
        }
        // A clone (task 28d) prepares a cut of kind `clone`: its pending
        // set is every written chunk, so the frozen view keeps all of
        // them. SnapshotCommit commits it and SnapshotAbort ends it once
        // the clone is hydrated; it is never uploaded.
        const auto* p = std::get_if<proto::SnapshotPrepare>(&op.args);
        const auto* cl = std::get_if<proto::CloneVolume>(&op.args);
        if (p != nullptr || cl != nullptr) {
            if (cl != nullptr && cl->cut_id == 0) {
                finish(proto::OpStatus::unknown_cut);
                return;
            }
            remember(op.op_id, OpRecord{out, led.size(), false});
            const auto cut_id = p != nullptr ? p->cut_id : cl->cut_id;
            const auto cut_kind = p != nullptr ? CutCommandKind::snapshot : CutCommandKind::clone;
            const auto timeout =
                p != nullptr ? std::chrono::milliseconds{p->timeout_ms} : _o.clone_cut_timeout;
            for (const auto& [bit, l] : led) {
                l->prepare_cut(cut_id, cut_kind, timeout,
                               [this, op_id = op.op_id, bit](CutAnswer a) {
                                   op_answered(op_id, bit, a.status);
                               });
            }
            return;
        }
        if (const auto* a = std::get_if<proto::SnapshotAbort>(&op.args)) {
            remember(op.op_id, OpRecord{out, led.size(), false});
            for (const auto& [bit, l] : led) {
                l->abort_cut(a->cut_id, [this, op_id = op.op_id, bit](CutAnswer r) {
                    op_answered(op_id, bit, r.status);
                });
            }
            return;
        }
        auto status = proto::OpStatus::ok;
        for (const auto& [bit, l] : led) {
            const auto a = l->commit_cut(std::get<proto::SnapshotCommit>(op.args).cut_id);
            if (a.status == CutStatus::ok) {
                out.detail |= bit;
            } else if (status == proto::OpStatus::ok) {
                status = op_status(a.status);
            }
        }
        finish(status);
    }

    // Group `id`'s bit in an op outcome's detail: its index in the layout.
    [[nodiscard]] static auto group_bit(std::uint64_t id, const Hosted& h) -> std::uint64_t {
        const auto layout = h.group->layout();
        if (!layout) {
            return 0;
        }
        const auto g = std::ranges::find(layout->groups, id, &proto::StripeGroup::group_id);
        if (g == layout->groups.end()) {
            return 0;
        }
        return std::uint64_t{1} << static_cast<unsigned>(g - layout->groups.begin());
    }

    // ── snapshot upload (task 27e) ──────────────────────────────────────────

    struct Upload {
        std::uint64_t op_id{0};
        std::vector<std::uint64_t> joined;  // later ops for the same cut
        std::uint64_t bit{0};               // the group's bit in their outcomes
        std::uint64_t volume{0};
        std::uint64_t cut{0};
        std::uint64_t term{0};
        UploadProgress progress;
        std::jthread thread;  // last: joined before the rest goes
    };

    // Group `id`'s share of `u`, or nothing when it cannot upload the cut:
    // no layout or geometry yet, or this replica does not hold the cut open.
    [[nodiscard]] static auto upload_job(std::uint64_t id, const Hosted& h,
                                         const proto::SnapshotUpload& u)
        -> std::optional<ColumnUploadJob> {
        const auto layout = h.group->layout();
        if (!layout || !h.group->open_cuts().contains(u.cut_id)) {
            return std::nullopt;
        }
        auto geometry = SnapshotGeometry::of(*layout);
        const auto g = std::ranges::find(layout->groups, id, &proto::StripeGroup::group_id);
        auto pending = h.group->pending_chunks(u.cut_id);
        if (!geometry || g == layout->groups.end() || !pending) {
            return std::nullopt;
        }
        const auto base = h.group->cut_base();
        return ColumnUploadJob{
            .geometry = *geometry,
            .group = static_cast<std::uint16_t>(g - layout->groups.begin()),
            .volume_id = layout->volume_id,
            .lineage_id = layout->lineage_id,
            .cut_id = u.cut_id,
            .base_cut = base.cut_id,
            .base_part = base.part,
            .pending = std::move(*pending),
            .prefix = {},
        };
    }

    auto start_upload(std::uint64_t op_id, std::uint64_t id, std::uint32_t store_id,
                      ColumnUploadJob job) -> void {
        auto& h = _hosted.at(id);
        auto& up = _uploads[id];
        up.op_id = op_id;
        up.joined.clear();
        up.bit = std::uint64_t{1} << job.group;
        up.volume = job.volume_id;
        up.cut = job.cut_id;
        up.term = h.local->leadership().term;
        up.progress.chunks_total = job.pending.size();
        up.thread = std::jthread([this, group = h.group, run = _o.upload, store_id, op_id, id,
                                  source = h.fetch, layout = h.group->layout(),
                                  job = std::move(job)](std::stop_token stop) mutable {
            // The group's fetch runs on the server's thread, as the
            // group's own fetches do (a clone's goes through fetch_clone).
            const SourceFetch fetch = [this, source](const proto::VolumeLayout& l, std::uint64_t g,
                                                     std::uint64_t c,
                                                     std::function<void(SourceChunk)> done) {
                post([source, l, g, c, done = std::move(done)]() mutable {
                    if (source) {
                        source(l, g, c, std::move(done));
                    } else {
                        done(std::unexpected(SourceError::unavailable));
                    }
                });
            };
            const auto cut = job.cut_id;
            const auto chunk_blocks = job.geometry.chunk_blocks();
            const ReadFrozen read =
                [group, cut, id, chunk_blocks, &fetch, &layout, &stop](
                    std::uint64_t lba, std::span<std::byte> out,
                    std::span<std::uint32_t> crcs) -> std::expected<bool, UploadError> {
                const auto r = group->read_frozen(cut, lba, out, crcs);
                if (!r) {
                    return std::unexpected(UploadError::read_failed);
                }
                if (!*r) {
                    return false;
                }
                // A chunk still to hydrate at the cut (task 28): its blocks
                // never written stand for the source's, fetched now.
                const auto c = lba / chunk_blocks;
                const auto unhydrated = group->unhydrated_at_cut(cut, c);
                if (!unhydrated) {
                    return std::unexpected(UploadError::read_failed);
                }
                if (*unhydrated &&
                    !fill_from_source(fetch, layout, id, c, lba % chunk_blocks, out, crcs, stop)) {
                    return std::unexpected(UploadError::read_failed);
                }
                return true;
            };
            const auto progress = [this, op_id, id](const UploadProgress& p) {
                post([this, op_id, id, p] {
                    if (auto it = _uploads.find(id);
                        it != _uploads.end() && it->second.op_id == op_id) {
                        it->second.progress = p;
                    }
                });
            };
            auto r = run(store_id, std::move(job), read, progress, stop);
            post([this, op_id, id, r = std::move(r)] { upload_finished(op_id, id, r); });
        });
    }

    // Fills the blocks of `out` never written (CRC 0 and all zeros, as the
    // frozen view reads them) from the source's column chunk `c`, starting
    // `offset` blocks into it; waits for the fetch. False when there is no
    // source to fetch from, or the fetch fails or returns a short chunk
    // (the upload fails and the controller retries it).
    [[nodiscard]] static auto fill_from_source(const SourceFetch& fetch,
                                               const std::optional<proto::VolumeLayout>& layout,
                                               std::uint64_t group_id, std::uint64_t c,
                                               std::uint64_t offset, std::span<std::byte> out,
                                               std::span<std::uint32_t> crcs,
                                               const std::stop_token& stop) -> bool {
        if (!fetch || !layout || !layout->source ||
            (layout->source->flags & proto::source_flags::foreign_key) != 0) {
            return false;
        }
        if (!any_unwritten(out, crcs)) {
            return true;  // every block written: nothing of the source shows
        }
        std::promise<SourceChunk> got;
        auto answer = got.get_future();
        fetch(*layout, group_id, c,
              [p = std::make_shared<std::promise<SourceChunk>>(std::move(got))](
                  SourceChunk r) mutable { p->set_value(std::move(r)); });
        while (answer.wait_for(std::chrono::milliseconds{100}) != std::future_status::ready) {
            if (stop.stop_requested()) {
                return false;
            }
        }
        const auto r = answer.get();
        if (!r) {
            return false;
        }
        return fill_unwritten(r->data, offset, out, crcs);
    }

    [[nodiscard]] static auto upload_status(UploadError e) -> proto::OpStatus {
        switch (e) {
            case UploadError::stopped:
                return proto::OpStatus::stale_epoch;  // leadership moved
            case UploadError::bad_job:
                return proto::OpStatus::unknown_cut;
            case UploadError::base_missing:
            case UploadError::base_corrupt:
            case UploadError::read_failed:
            case UploadError::lost_block:
            case UploadError::store_failed:
            case UploadError::hash_failed:
                return proto::OpStatus::io_error;
        }
        return proto::OpStatus::io_error;
    }

    auto send_progress(std::uint64_t volume, std::uint64_t cut, const UploadProgress& p,
                       proto::SnapshotState state) -> void {
        if (_o.report) {
            _o.report(proto::ReportBody{proto::SnapshotProgress{.volume_id = volume,
                                                                .cut_id = cut,
                                                                .chunks_done = p.chunks_done,
                                                                .chunks_total = p.chunks_total,
                                                                .bytes_uploaded = p.bytes_uploaded,
                                                                .state = state,
                                                                .slot = 0,
                                                                .manifest_name = {}}});
        }
    }

    // An uploader's result, on the driving thread: its part goes into the
    // group's log, or the op hears why not.
    auto upload_finished(std::uint64_t op_id, std::uint64_t id,
                         const std::expected<UploadResult, UploadError>& r) -> void {
        const auto it = _uploads.find(id);
        if (it == _uploads.end() || it->second.op_id != op_id) {
            return;
        }
        const auto volume = it->second.volume;
        const auto cut = it->second.cut;
        const auto bit = it->second.bit;
        auto ops = std::move(it->second.joined);
        ops.insert(ops.begin(), op_id);
        auto progress = r ? r->progress : it->second.progress;
        _uploads.erase(it);  // the thread has returned: a quick join
        const auto answer = [this, ops, bit](proto::OpStatus st) {
            for (const auto op : ops) {
                op_answered(op, bit, st);
            }
        };
        if (!r) {
            send_progress(volume, cut, progress, proto::SnapshotState::failed);
            answer(upload_status(r.error()));
            return;
        }
        send_progress(volume, cut, progress, proto::SnapshotState::uploading);
        const auto h = _hosted.find(id);
        if (h == _hosted.end()) {
            answer(proto::OpStatus::stale_epoch);
            return;
        }
        h->second.local->complete_cut(cut, r->part,
                                      [answer](CutAnswer a) { answer(op_status(a.status)); });
    }

    // Stops uploaders whose group this server no longer leads in the term
    // they started in, and reports the rest's progress, one report per
    // volume and cut.
    auto watch_uploads(clock::time_point now) -> void {
        if (_uploads.empty()) {
            return;
        }
        std::map<std::pair<std::uint64_t, std::uint64_t>, UploadProgress> sum;
        for (auto& [id, up] : _uploads) {
            const auto h = _hosted.find(id);
            const bool leads = h != _hosted.end() && h->second.local->leadership().leading &&
                               h->second.local->leadership().term == up.term;
            if (!leads) {
                up.thread.request_stop();
            }
            auto& s = sum[{up.volume, up.cut}];
            s.chunks_done += up.progress.chunks_done;
            s.chunks_total += up.progress.chunks_total;
            s.bytes_uploaded += up.progress.bytes_uploaded;
        }
        if (now < _next_progress) {
            return;
        }
        _next_progress = now + _o.progress_interval;
        for (const auto& [key, p] : sum) {
            send_progress(key.first, key.second, p, proto::SnapshotState::uploading);
        }
    }

    auto remember(std::uint64_t op_id, OpRecord rec) -> void {
        _ops[op_id] = std::move(rec);
        _op_order.push_back(op_id);
        while (_op_order.size() > max_op_records) {
            const auto old = _op_order.front();
            _op_order.pop_front();
            if (auto it = _ops.find(old); it != _ops.end() && it->second.done) {
                _ops.erase(it);
            } else {
                _op_order.push_back(old);  // still answering: keep it
                break;
            }
        }
    }

    [[nodiscard]] auto self_in(const proto::StripeGroup& g) const -> const proto::LayoutMember* {
        const auto it = std::ranges::find(g.members, _o.server_id, &proto::LayoutMember::server_id);
        return it == g.members.end() ? nullptr : &*it;
    }

    auto on_layout(proto::VolumeLayout l, std::vector<std::byte> frame) -> void {
        auto& slot = _layouts[l.volume_id];
        if (!slot.second.empty() && slot.first.epoch >= l.epoch) {
            return;
        }
        slot = {std::move(l), std::move(frame)};
        bump(&ServerStats::layouts);
        const auto& layout = slot.first;
        for (const auto& g : layout.groups) {
            const auto* me = self_in(g);
            if (me == nullptr || !_o.data_role) {
                continue;
            }
            if (!_o.space.contains(_o.space.first() | g.group_id) ||
                g.group_id >= (std::uint64_t{1} << service_node::group_space::k_shift)) {
                continue;  // outside the module's group space: cannot host it
            }
            if (auto h = _hosted.find(g.group_id); h != _hosted.end()) {
                h->second.dropped = false;
                continue;
            }
            if (auto seed = read_seed(g.group_id)) {
                open_group(layout, g, *me, *seed);
                continue;
            }
            auto& c = _creating[g.group_id];
            c.volume = layout.volume_id;
            c.epoch = layout.epoch;
            c.digest = members_digest(g);
            c.next_probe = clock::time_point{};
        }
        // Hosted groups of this volume the layout no longer names us in.
        for (auto& [id, h] : _hosted) {
            if (h.volume != layout.volume_id) {
                continue;
            }
            const auto g = std::ranges::find(layout.groups, id, &proto::StripeGroup::group_id);
            h.dropped = g == layout.groups.end() || self_in(*g) == nullptr;
        }
        std::erase_if(_creating, [&](const auto& kv) {
            if (kv.second.volume != layout.volume_id) {
                return false;
            }
            const auto g =
                std::ranges::find(layout.groups, kv.first, &proto::StripeGroup::group_id);
            return g == layout.groups.end() || self_in(*g) == nullptr;
        });
        refresh_forwards(layout);
        refresh_peers();
    }

    // Task 14: the groups of `layout` this server serves as a named
    // gateway without hosting them. A group it hosts (or is creating) is
    // served locally; one it neither hosts nor forwards is unknown here.
    auto refresh_forwards(const proto::VolumeLayout& layout) -> void {
        const bool named = _o.gateway_role && _o.forward &&
                           std::ranges::any_of(layout.gateways, [&](const proto::LayoutGateway& g) {
                               return g.server_id == _o.server_id;
                           });
        for (auto it = _forwards.begin(); it != _forwards.end();) {
            const auto g =
                std::ranges::find(layout.groups, it->first, &proto::StripeGroup::group_id);
            const bool keep = it->second.volume != layout.volume_id ||
                              (named && g != layout.groups.end() && !_hosted.contains(it->first) &&
                               !_creating.contains(it->first));
            if (keep) {
                ++it;
                continue;
            }
            if (!_hosted.contains(it->first)) {
                _gateway->remove_group(it->first);
            }
            it = _forwards.erase(it);
        }
        if (!named) {
            return;
        }
        for (const auto& g : layout.groups) {
            if (_hosted.contains(g.group_id) || _creating.contains(g.group_id)) {
                continue;
            }
            if (auto it = _forwards.find(g.group_id); it != _forwards.end()) {
                it->second.group->set_layout(layout);
                continue;
            }
            auto fg = std::make_shared<ForwardGroup>(
                g.group_id, layout, _o.forward,
                [this](std::function<void()> fn) { post(std::move(fn)); }, _routes, _forward_stats,
                _o.forward_options);
            _gateway->add_group(fg);
            _forwards[g.group_id] = {layout.volume_id, std::move(fg)};
        }
    }

    // The newest layout's entry for group `id`, if this volume still has it.
    [[nodiscard]] auto layout_group(std::uint64_t volume, std::uint64_t id) const
        -> const proto::StripeGroup* {
        const auto it = _layouts.find(volume);
        if (it == _layouts.end()) {
            return nullptr;
        }
        const auto g =
            std::ranges::find(it->second.first.groups, id, &proto::StripeGroup::group_id);
        return g == it->second.first.groups.end() ? nullptr : &*g;
    }

    auto refresh_peers() -> void {
        std::set<std::uint64_t> allowed;
        std::map<std::uint64_t, proto::LayoutMember> addresses;
        for (const auto& [volume, l] : _layouts) {
            for (const auto& g : l.first.groups) {
                const bool ours = self_in(g) != nullptr || _hosted.contains(g.group_id);
                for (const auto& m : g.members) {
                    addresses[m.server_id] = m;
                    if (ours && m.server_id != _o.server_id) {
                        allowed.insert(m.server_id);
                    }
                }
            }
        }
        const std::lock_guard lock{_peers_mu};
        _allowed = std::move(allowed);
        _addresses = std::move(addresses);
    }

    auto propose_layout(std::uint64_t id, Hosted& h, node_type& n, clock::time_point now) -> void {
        const auto it = _layouts.find(h.volume);
        if (it == _layouts.end() || now < h.next_layout ||
            h.group->layout_epoch() >= it->second.first.epoch) {
            return;
        }
        h.next_layout = now + _o.layout_retry;
        auto c = h.group->layout_command(it->second.second);
        if (!c) {
            return;
        }
        (void)id;
        n.submit_command(encode_command(*c), _o.propose_timeout)
            .thenValue([](auto&&) {})
            .thenError([](const std::exception_ptr&) {})
            .detach();
    }

    // ── creating and opening replicas ───────────────────────────────────────

    [[nodiscard]] auto seed_path(std::uint64_t group) const -> std::filesystem::path {
        return _o.state_dir / (group_dir_name(group) + ".seed");
    }
    [[nodiscard]] auto store_path(std::uint8_t drive, std::uint64_t group) const
        -> std::optional<std::filesystem::path> {
        if (drive >= _o.drives.size()) {
            return std::nullopt;
        }
        return _o.drives[drive] / group_dir_name(group);
    }

    [[nodiscard]] auto read_seed(std::uint64_t group) const -> std::optional<SeedRecord> {
        if (!_o.files->exists(seed_path(group))) {
            return std::nullopt;
        }
        auto f = _o.files->open(seed_path(group), false);
        if (!f) {
            return std::nullopt;
        }
        std::array<std::byte, 17> raw{};
        if (!(*f)->pread(0, raw)) {
            return std::nullopt;
        }
        ak::wire::Reader r{raw};
        SeedRecord s;
        s.epoch = r.le64().value_or(0);
        s.digest = r.le64().value_or(0);
        s.founder = r.u8().value_or(0) != 0;
        return s;
    }

    [[nodiscard]] auto write_seed(std::uint64_t group, const SeedRecord& s) -> bool {
        std::vector<std::byte> raw;
        ak::wire::Writer w{raw};
        w.le64(s.epoch);
        w.le64(s.digest);
        w.u8(s.founder ? 1 : 0);
        auto f = _o.files->open(seed_path(group), true);
        return f && (*f)->pwrite(0, raw) && (*f)->sync() && _o.files->sync_dir(_o.state_dir);
    }

    auto probe_if_due(std::uint64_t id, Creating& c, clock::time_point now) -> void {
        if (c.outstanding != 0 || now < c.next_probe) {
            return;
        }
        const auto* g = layout_group(c.volume, id);
        if (g == nullptr) {
            return;
        }
        c.next_probe = now + _o.probe_retry;
        c.answers.clear();
        ++c.round;
        for (const auto& m : g->members) {
            if (m.server_id == _o.server_id) {
                continue;
            }
            c.answers[m.server_id] = std::nullopt;
            ++c.outstanding;
            _o.peers->send(m, encode(PeerRequest{ProbeRequest{id}}),
                           [inbox = _inbox, this, id, round = c.round,
                            server = m.server_id](std::optional<std::vector<std::byte>> answer) {
                               inbox->post([this, id, round, server, answer = std::move(answer)] {
                                   on_probe_answer(id, round, server, answer);
                               });
                           });
        }
        if (c.outstanding == 0) {
            decide(id);  // a group of one
        }
    }

    auto on_probe_answer(std::uint64_t id, std::uint64_t round, std::uint64_t server,
                         const std::optional<std::vector<std::byte>>& bytes) -> void {
        const auto it = _creating.find(id);
        if (it == _creating.end() || it->second.round != round) {
            return;
        }
        auto& c = it->second;
        if (bytes) {
            c.answers[server] = decode_probe_answer(*bytes);
        }
        if (--c.outstanding == 0) {
            decide(id);
        }
    }

    // Found the group, join it as a learner, or wait (header comment).
    auto decide(std::uint64_t id) -> void {
        const auto it = _creating.find(id);
        if (it == _creating.end()) {
            return;
        }
        const auto c = it->second;
        bool join = false;
        bool wait = false;
        for (const auto& [server, a] : c.answers) {
            if (!a) {
                wait = true;
                continue;
            }
            switch (a->state) {
                case ReplicaState::established:
                    join = true;
                    break;
                case ReplicaState::fresh:
                    join = join || a->digest != c.digest;
                    break;
                case ReplicaState::absent:
                    wait = wait || a->epoch > c.epoch || (a->digest != 0 && a->digest != c.digest);
                    break;
            }
        }
        if (!join && wait) {
            return;  // probe again next round
        }
        const auto lit = _layouts.find(c.volume);
        const auto* g = layout_group(c.volume, id);
        const auto* me = g == nullptr ? nullptr : self_in(*g);
        if (me == nullptr) {
            _creating.erase(it);
            return;
        }
        const auto layout = lit->second.first;
        const auto group = *g;
        const auto member = *me;
        _creating.erase(it);
        if (!create_group(layout, group, member, !join)) {
            bump(&ServerStats::create_failures);
            auto& again = _creating[id];
            again = c;
            again.outstanding = 0;
            again.next_probe = clock::now() + _o.probe_retry;
            return;
        }
        bump(join ? &ServerStats::joined : &ServerStats::founded);
    }

    [[nodiscard]] auto seed_configuration(const proto::StripeGroup& g, bool founder) const
        -> kythira::cluster_configuration<node_id> {
        kythira::cluster_configuration<node_id> c;
        for (const auto& m : g.members) {
            const bool self = m.server_id == _o.server_id;
            const auto id = to_node_id<node_id>(m.server_id);
            if (m.kind == proto::MemberKind::learner || (self && !founder)) {
                c._learners.push_back(id);
                continue;
            }
            c._nodes.push_back(id);
            if (m.kind == proto::MemberKind::witness) {
                c._witnesses.push_back(id);
            }
        }
        return c;
    }

    // Creates the store and the seeded log, then records the seed and opens
    // the replica. A failure leaves nothing a restart would open.
    auto create_group(const proto::VolumeLayout& l, const proto::StripeGroup& g,
                      const proto::LayoutMember& me, bool founder) -> bool {
        const auto geometry = ColumnGeometry::of(l, g.group_id);
        if (!geometry) {
            return false;
        }
        if (me.kind != proto::MemberKind::witness) {
            const auto dir = store_path(me.drive, g.group_id);
            if (!dir) {
                return false;
            }
            (void)BlockStore::destroy(*_o.files, *dir);  // an unfinished earlier attempt
            auto s = BlockStore::create(
                *_o.files, *dir,
                {g.group_id, _o.server_id, geometry->column_blocks(), geometry->block_size});
            if (!s) {
                return false;
            }
        }
        if (_o.log_remove) {
            _o.log_remove(g.group_id);
        }
        {
            auto log = _o.log_factory(g.group_id);
            log.save_current_term(seed_term);
            log.save_snapshot(
                typename log_engine::snapshot_t{._last_included_index = seed_index,
                                                ._last_included_term = seed_term,
                                                ._configuration = seed_configuration(g, founder),
                                                ._state_machine_state = {}});
        }
        const SeedRecord seed{l.epoch, members_digest(g), founder};
        if (!write_seed(g.group_id, seed)) {
            return false;
        }
        return open_group(l, g, me, seed);
    }

    // Opens a replica whose creation finished: store, suspect recovery, node.
    auto open_group(const proto::VolumeLayout& l, const proto::StripeGroup& g,
                    const proto::LayoutMember& me, const SeedRecord& seed) -> bool {
        const auto geometry = ColumnGeometry::of(l, g.group_id);
        if (!geometry) {
            return false;
        }
        std::shared_ptr<StripeGroup> group;
        auto log = _o.log_factory(g.group_id);
        if (me.kind == proto::MemberKind::witness) {
            group = std::make_shared<StripeGroup>(g.group_id, geometry->block_size);
        } else {
            const auto dir = store_path(me.drive, g.group_id);
            if (!dir) {
                return false;
            }
            auto s = BlockStore::open(*_o.files, *dir);
            if (!s) {
                return false;
            }
            group = std::make_shared<StripeGroup>(g.group_id, std::move(*s));
            group->set_window_limit(_o.window_limit);
            std::map<std::uint64_t, std::vector<std::byte>> unapplied;
            const auto last = log.get_last_log_index();
            for (auto i = group->apply_mark() + 1; i <= last; ++i) {
                auto e = log.get_log_entry(i);
                if (e && e->type() == kythira::entry_type::normal) {
                    unapplied[i] = e->command();
                }
            }
            group->recover_suspect(unapplied);
        }
        _opening.emplace(std::move(log), std::make_shared<sink_type>(group));
        _opening_group = group;
        const auto host_id = _o.space.to_host(g.group_id);
        try {
            _host->create_group(typename raft_host::descriptor_type{
                ._group_id = host_id,
                ._range = {._start = group_dir_name(g.group_id),
                           ._end = group_dir_name(g.group_id) + '\x01'},
                ._epoch = {},
                ._voters = {},
                ._learners = {},
                ._leader_hint = std::nullopt});
        } catch (const std::exception&) {
            _opening.reset();
            _opening_group.reset();
            return false;
        }
        _opening_group.reset();
        auto* n = _host->group_node(host_id);
        if (n == nullptr) {
            return false;
        }
        auto opts = _o.group;
        // Clones hydrate from their source's leader over the peer channel
        // (task 28c); snapshots and images through the configured fetch.
        opts.fetch_source = [this, stores = _o.group.fetch_source](
                                const proto::VolumeLayout& layout, std::uint64_t group_id,
                                std::uint64_t chunk, std::function<void(SourceChunk)> done) {
            if (layout.source && layout.source->kind == proto::LayoutSourceKind::volume_cut) {
                fetch_clone(layout, group_id, chunk, std::move(done), 0);
            } else if (stores) {
                stores(layout, group_id, chunk, std::move(done));
            } else {
                done(std::unexpected(SourceError::unavailable));
            }
        };
        auto outer = opts.report;
        opts.report = [this, volume = l.volume_id, drive = me.drive,
                       outer = std::move(outer)](proto::GroupFault f) {
            f.volume_id = f.volume_id != 0 ? f.volume_id : volume;
            f.drive = drive;
            if (outer) {
                outer(f);
            }
            if (_o.report) {
                _o.report(proto::ReportBody{f});
            }
        };
        const auto id = g.group_id;
        auto local = std::make_shared<RaftLocalGroup<node_type>>(
            *n, group, [inbox = _inbox](std::function<void()> fn) { inbox->post(std::move(fn)); },
            [this, id](BlockRange r, std::function<void(PeerCopyResult)> done) {
                peer_copy(id, r, std::move(done));
            },
            opts);
        Hosted h;
        h.volume = l.volume_id;
        h.kind = me.kind;
        h.drive = me.drive;
        h.group = group;
        h.local = local;
        h.fetch = opts.fetch_source;
        _hosted[id] = std::move(h);
        _gateway->add_group(local);
        if (_o.scrub && me.kind != proto::MemberKind::witness) {
            scrubber(me.drive).add(id, geometry->column_blocks(), geometry->block_size,
                                   clock::now());
        }
        (void)seed;
        bump(&ServerStats::opened);
        refresh_peers();
        return true;
    }

    auto take_opening() -> engine_type {
        auto e = std::move(*_opening);
        _opening.reset();
        return engine_type{std::move(e.first), std::move(e.second)};
    }

    // This replica's own configuration in force no longer lists it.
    [[nodiscard]] auto removed(node_type& n) const -> bool {
        const auto cfg = n.current_configuration();
        const auto listed = [&](const auto& ids) {
            return std::ranges::find(ids, to_node_id<node_id>(_o.server_id)) != ids.end();
        };
        return !cfg.is_joint_consensus() && !listed(cfg.nodes()) && !listed(cfg.learners());
    }

    // A dropped member asks the group's other members; the leader's answer
    // says whether its configuration still lists this server.
    auto ask_leader(std::uint64_t id, const Hosted& h) -> void {
        const auto* g = layout_group(h.volume, id);
        if (g == nullptr) {
            return;
        }
        for (const auto& m : g->members) {
            if (m.server_id == _o.server_id) {
                continue;
            }
            _o.peers->send(m, encode(PeerRequest{ProbeRequest{id}}),
                           [inbox = _inbox, this, id](std::optional<std::vector<std::byte>> bytes) {
                               const auto a = bytes ? decode_probe_answer(*bytes) : std::nullopt;
                               if (!a || !a->leading || a->lists_you) {
                                   return;
                               }
                               inbox->post([this, id] {
                                   const auto it = _hosted.find(id);
                                   if (it != _hosted.end() && it->second.dropped) {
                                       retire_group(id);
                                   }
                               });
                           });
        }
    }

    auto retire_group(std::uint64_t id) -> void {
        const auto it = _hosted.find(id);
        if (it == _hosted.end()) {
            return;
        }
        const auto drive = it->second.drive;
        const auto kind = it->second.kind;
        _gateway->remove_group(id);
        if (_o.scrub) {
            scrubber(drive).remove(id);
        }
        it->second.local.reset();
        _hosted.erase(it);
        (void)_host->destroy_group(_o.space.to_host(id),
                                   kythira::tombstone_reason::replica_removed);
        (void)_o.files->remove_all(seed_path(id));
        if (kind != proto::MemberKind::witness) {
            if (const auto dir = store_path(drive, id)) {
                (void)BlockStore::destroy(*_o.files, *dir);
            }
        }
        if (_o.log_remove) {
            _o.log_remove(id);
        }
        bump(&ServerStats::retired);
        refresh_peers();
    }

    // ── peers ───────────────────────────────────────────────────────────────

    // The other data members of a hosted group in the newest layout.
    [[nodiscard]] auto data_peers(std::uint64_t id) const -> std::vector<proto::LayoutMember> {
        std::vector<proto::LayoutMember> out;
        const auto it = _hosted.find(id);
        if (it == _hosted.end()) {
            return out;
        }
        const auto* g = layout_group(it->second.volume, id);
        if (g == nullptr) {
            return out;
        }
        for (const auto& m : g->members) {
            if (m.server_id != _o.server_id && m.kind == proto::MemberKind::data) {
                out.push_back(m);
            }
        }
        return out;
    }

    // RaftLocalGroup's PeerCopy: every other data member is asked at once;
    // the first copy wins, `corrupt` only if every one that answered says
    // its copy reads bad, `suspect` if every one answered and none can
    // vouch for its copy (bad or suspect, at least one suspect).
    auto peer_copy(std::uint64_t id, BlockRange r, std::function<void(PeerCopyResult)> done)
        -> void {
        const auto peers = data_peers(id);
        const auto h = _hosted.find(id);
        auto* n = h == _hosted.end() ? nullptr : _host->group_node(_o.space.to_host(id));
        if (peers.empty() || n == nullptr) {
            done(PeerCopyResult{});
            return;
        }
        struct Gather {
            std::mutex mu;
            std::size_t waiting{0};
            bool answered{false};
            bool all_corrupt{true};
            bool all_unvouched{true};
            bool any_suspect{false};
            bool finished{false};
            std::function<void(PeerCopyResult)> done;
        };
        auto gather = std::make_shared<Gather>();
        gather->waiting = peers.size();
        gather->done = std::move(done);
        const CopyRequest req{id, r, n->get_current_term(), n->last_log_index()};
        const auto block_size = h->second.group->block_size();
        for (const auto& p : peers) {
            _o.peers->send(
                p, encode(PeerRequest{req}),
                [gather, block_size](std::optional<std::vector<std::byte>> bytes) {
                    // Any thread: RaftLocalGroup posts `done` itself.
                    std::optional<CopyAnswer> a;
                    if (bytes) {
                        a = decode_copy_answer(*bytes, block_size);
                    }
                    std::function<void(PeerCopyResult)> fire;
                    PeerCopyResult result;
                    {
                        const std::lock_guard lock{gather->mu};
                        if (gather->finished) {
                            return;
                        }
                        --gather->waiting;
                        if (a && a->status == CopyStatus::copied && a->command) {
                            gather->finished = true;
                            result = PeerCopyResult{std::move(a->command)};
                            fire = std::move(gather->done);
                        } else {
                            if (a) {
                                gather->answered = true;
                            }
                            gather->all_corrupt =
                                gather->all_corrupt && (a && a->status == CopyStatus::corrupt);
                            gather->all_unvouched =
                                gather->all_unvouched && (a && (a->status == CopyStatus::corrupt ||
                                                                a->status == CopyStatus::suspect));
                            gather->any_suspect =
                                gather->any_suspect || (a && a->status == CopyStatus::suspect);
                            if (gather->waiting == 0) {
                                gather->finished = true;
                                const bool corrupt = gather->answered && gather->all_corrupt;
                                result = PeerCopyResult{
                                    std::nullopt, corrupt,
                                    !corrupt && gather->all_unvouched && gather->any_suspect};
                                fire = std::move(gather->done);
                            }
                        }
                    }
                    if (fire) {
                        fire(std::move(result));
                    }
                });
        }
    }

    auto serve_peer(std::uint64_t from, const std::vector<std::byte>& bytes,
                    std::function<void(std::vector<std::byte>)> done) -> void {
        bump(&ServerStats::peer_requests);
        auto req = decode_request(bytes);
        // A probe tells little and must reach a member the layout dropped
        // (it asks whether the leader still lists it); copies and suspect
        // reports come only from members.
        if (!req) {
            done({});
            return;
        }
        if (const auto* p = std::get_if<ProbeRequest>(&*req)) {
            done(encode(probe(p->group, from)));
        } else if (const auto* rc = std::get_if<ReadCutRequest>(&*req)) {
            // A clone's members are not this group's: read_cut checks them.
            done(encode(read_cut(*rc, from)));
        } else if (!allowed_peer(from)) {
            done({});
        } else if (auto* c = std::get_if<CopyRequest>(&*req)) {
            _copies.push_back(WaitingCopy{*c, clock::now() + _o.copy_wait, std::move(done)});
            serve_waiting_copies(clock::now());
        } else {
            const auto& s = std::get<SuspectReport>(*req);
            const auto it = _hosted.find(s.group);
            if (it != _hosted.end() && s.member == from) {
                it->second.local->report_member_suspect(s.member, s.ranges);
            }
            done({std::byte{0}});
        }
    }

    [[nodiscard]] auto probe(std::uint64_t id, std::uint64_t asker) const -> ProbeAnswer {
        if (const auto it = _hosted.find(id); it != _hosted.end()) {
            auto* n = _host->group_node(_o.space.to_host(id));
            const auto seed = read_seed(id);
            const bool past = n == nullptr || n->last_log_index() > seed_index ||
                              it->second.group->apply_mark() > seed_index;
            ProbeAnswer a{past ? ReplicaState::established : ReplicaState::fresh,
                          seed ? seed->epoch : 0, seed ? seed->digest : 0};
            if (n != nullptr && it->second.local->leadership().leading) {
                a.leading = true;
                const auto cfg = n->current_configuration();
                const auto listed = [&](const auto& ids) {
                    return std::ranges::find(ids, to_node_id<node_id>(asker)) != ids.end();
                };
                a.lists_you =
                    cfg.is_joint_consensus() || listed(cfg.nodes()) || listed(cfg.learners());
            }
            return a;
        }
        if (const auto it = _creating.find(id); it != _creating.end()) {
            return {ReplicaState::absent, it->second.epoch, it->second.digest};
        }
        return {ReplicaState::absent, 0, 0};
    }

    auto serve_waiting_copies(clock::time_point now) -> void {
        std::erase_if(_copies, [&](WaitingCopy& w) {
            const auto it = _hosted.find(w.req.group);
            auto* n =
                it == _hosted.end() ? nullptr : _host->group_node(_o.space.to_host(w.req.group));
            CopyAnswer a;
            if (n == nullptr || n->get_current_term() != w.req.term) {
                w.done(encode(a));
                return true;
            }
            if (n->last_applied_index() < w.req.index) {
                if (now < w.deadline) {
                    return false;
                }
                w.done(encode(a));
                return true;
            }
            auto c = it->second.group->copy_out_checked(w.req.range);
            if (c.command) {
                a.status = CopyStatus::copied;
                a.command = std::move(c.command);
                bump(&ServerStats::copies_served);
            } else if (c.corrupt) {
                a.status = CopyStatus::corrupt;
            } else if (c.suspect) {
                a.status = CopyStatus::suspect;
            }
            w.done(encode(a));
            return true;
        });
    }

    // ── clones (task 28c) ───────────────────────────────────────────────────

    // read_cut, served: only by the source group's leader, only to a data
    // member of a layout that clones this group's volume (the controller
    // gives each side the other's layout), one column chunk as cut
    // `cut_id` froze it.
    [[nodiscard]] auto read_cut(const ReadCutRequest& rc, std::uint64_t from) -> ReadCutAnswer {
        ReadCutAnswer a;
        const auto it = _hosted.find(rc.group);
        if (it == _hosted.end() || it->second.kind != proto::MemberKind::data ||
            !clone_member(from, it->second.volume)) {
            return a;  // not_ready
        }
        const auto lead = it->second.local->leadership();
        if (!lead.leading) {
            a.status = ReadCutStatus::not_leader;
            a.leader = lead.leader_server;
            return a;
        }
        const auto& group = *it->second.group;
        const auto layout = group.layout();
        const auto geo = group.geometry();
        const auto snap = layout ? SnapshotGeometry::of(*layout)
                                 : std::expected<SnapshotGeometry, GeometryError>{
                                       std::unexpected(GeometryError::bad_layout)};
        if (!geo || !snap) {
            return a;
        }
        const auto cb = snap->chunk_blocks();
        a.status = ReadCutStatus::ok;
        if (rc.chunk > geo->column_blocks() / cb || rc.chunk * cb >= geo->column_blocks()) {
            return a;  // past the column: nothing
        }
        const auto lba = rc.chunk * cb;
        const auto len = std::min(cb, geo->column_blocks() - lba);
        std::vector<std::byte> data(len * group.block_size());
        std::vector<std::uint32_t> crcs(len);
        const auto read = it->second.group->read_frozen(rc.cut_id, lba, data, crcs);
        if (!read) {
            a.status = ReadCutStatus::gone;
            return a;
        }
        if (!*read) {
            a.status = ReadCutStatus::corrupt;
            return a;
        }
        if (std::ranges::any_of(data, [](std::byte b) { return b != std::byte{0}; })) {
            a.data = std::move(data);
        }
        bump(&ServerStats::cut_reads_served);
        return a;
    }

    // `server` is a data member of a layout made from a cut of `volume`.
    [[nodiscard]] auto clone_member(std::uint64_t server, std::uint64_t volume) const -> bool {
        for (const auto& [_, l] : _layouts) {
            const auto& src = l.first.source;
            if (!src || src->kind != proto::LayoutSourceKind::volume_cut ||
                src->source_volume != volume) {
                continue;
            }
            for (const auto& g : l.first.groups) {
                for (const auto& m : g.members) {
                    if (m.server_id == server && m.kind == proto::MemberKind::data) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    // The fetch for a clone's group: column chunk `chunk` of the same
    // group index of the source volume, from the source group's leader
    // (the one last seen leading, else each data member in turn, which
    // names the leader it knows). Driving thread; `done` may run on any.
    auto fetch_clone(const proto::VolumeLayout& layout, std::uint64_t group_id, std::uint64_t chunk,
                     std::function<void(SourceChunk)> done, std::size_t attempt) -> void {
        const auto& src = *layout.source;
        const auto source = _layouts.find(src.source_volume);
        const auto g = std::ranges::find(layout.groups, group_id, &proto::StripeGroup::group_id);
        if (source == _layouts.end() || g == layout.groups.end() ||
            source->second.first.groups.size() != layout.groups.size()) {
            done(std::unexpected(SourceError::unavailable));  // its layout has not come yet
            return;
        }
        const auto& sg =
            source->second.first.groups[static_cast<std::size_t>(g - layout.groups.begin())];
        std::vector<proto::LayoutMember> data;
        for (const auto& m : sg.members) {
            if (m.kind == proto::MemberKind::data) {
                data.push_back(m);
            }
        }
        if (data.empty() || attempt > data.size() + 1) {
            done(std::unexpected(SourceError::unavailable));
            return;
        }
        const proto::LayoutMember* to = &data[attempt % data.size()];
        if (const auto known = _clone_leaders.find(sg.group_id); known != _clone_leaders.end()) {
            const auto m = std::ranges::find(data, known->second, &proto::LayoutMember::server_id);
            if (m != data.end()) {
                to = &*m;
            }
        }
        const auto block_size = layout.block_size;
        const auto source_group = sg.group_id;
        bump(&ServerStats::cut_reads_sent);
        _o.peers->send(
            *to, encode(PeerRequest{ReadCutRequest{source_group, src.cut_id, chunk}}),
            [this, inbox = _inbox, layout, group_id, chunk, done = std::move(done), attempt,
             block_size, source_group,
             asked = to->server_id](std::optional<std::vector<std::byte>> bytes) mutable {
                std::optional<ReadCutAnswer> a;
                if (bytes) {
                    a = decode_read_cut_answer(*bytes, block_size);
                }
                if (a && a->status == ReadCutStatus::ok) {
                    done(SourceData{std::move(a->data), 1});
                    return;
                }
                if (a && a->status == ReadCutStatus::gone) {
                    done(std::unexpected(SourceError::failed));
                    return;
                }
                if (a && a->status == ReadCutStatus::corrupt) {
                    done(std::unexpected(SourceError::unavailable));  // its repair may mend it
                    return;
                }
                // Not the leader, not ready, or no answer: ask again from
                // the driving thread, where the next member is chosen.
                const auto leader = a && a->status == ReadCutStatus::not_leader ? a->leader : 0;
                // The inbox drops it once the server has stopped.
                inbox->post([this, layout = std::move(layout), group_id, chunk,
                             done = std::move(done), attempt, source_group, asked,
                             leader]() mutable {
                    if (leader != 0 && leader != asked) {
                        _clone_leaders[source_group] = leader;
                    } else {
                        _clone_leaders.erase(source_group);
                    }
                    fetch_clone(layout, group_id, chunk, std::move(done), attempt + 1);
                });
            });
    }

    // Followers tell the leader what is suspect in their columns.
    auto relay_suspect() -> void {
        for (auto& [id, h] : _hosted) {
            if (h.kind == proto::MemberKind::witness) {
                continue;
            }
            auto* n = _host->group_node(_o.space.to_host(id));
            if (n == nullptr || n->is_leader()) {
                continue;
            }
            const auto known = n->known_leader();
            const auto leader = known ? to_server_id(*known) : std::uint64_t{0};
            if (leader == 0 || leader == _o.server_id) {
                continue;
            }
            const auto to = peer_member(leader);
            if (!to) {
                continue;
            }
            SuspectReport s{id, _o.server_id, h.group->suspect()};
            _o.peers->send(*to, encode(PeerRequest{std::move(s)}),
                           [](std::optional<std::vector<std::byte>>) {});
        }
    }

    // ── reports ─────────────────────────────────────────────────────────────

    auto report_status() -> void {
        if (!_o.report) {
            return;
        }
        proto::GroupStatus status;
        std::map<std::uint8_t, proto::DriveCapacity> drives;
        for (std::size_t d = 0; d < _o.drives.size(); ++d) {
            auto& c = drives[static_cast<std::uint8_t>(d)];
            c.drive = static_cast<std::uint8_t>(d);
        }
        for (auto& [id, h] : _hosted) {
            auto* n = _host->group_node(_o.space.to_host(id));
            if (n == nullptr) {
                continue;
            }
            proto::GroupStatusEntry e;
            e.volume_id = h.volume;
            e.group_id = id;
            e.epoch = h.group->layout_epoch();
            e.term = n->get_current_term();
            e.applied_index = n->last_applied_index();
            e.commit_index = e.applied_index;
            e.kind = static_cast<std::uint8_t>(h.kind);
            e.drive = h.drive;
            const auto cfg = n->current_configuration();
            const bool learner =
                std::ranges::find(cfg.learners(), to_node_id<node_id>(_o.server_id)) !=
                cfg.learners().end();
            if (h.local->store_failed()) {
                e.state = proto::GroupMemberState::store_failed;
            } else if (h.local->leadership().leading) {
                e.state = proto::GroupMemberState::leader;
            } else if (learner) {
                e.state = proto::GroupMemberState::learner;
            } else {
                e.state = proto::GroupMemberState::follower;
            }
            if (h.kind != proto::MemberKind::witness) {
                const auto bytes = h.group->written_blocks() * h.group->block_size();
                e.allocated_bytes = bytes;
                e.unhydrated_chunks = static_cast<std::uint32_t>(std::min<std::uint64_t>(
                    h.group->unhydrated_chunks(), std::numeric_limits<std::uint32_t>::max()));
                auto& c = drives[h.drive];
                c.allocated_bytes += bytes;
                if (const auto geo = h.group->geometry()) {
                    c.reserved_bytes += geo->column_blocks() * geo->block_size;
                }
                ++c.replicas;
            }
            status.entries.push_back(e);
        }
        if (!status.entries.empty()) {
            _o.report(proto::ReportBody{status});
        }
        proto::Capacity cap;
        for (auto& [d, c] : drives) {
            if (const auto free = _o.files->free_bytes(_o.drives[d])) {
                c.capacity_bytes = *free + c.allocated_bytes;
            }
            cap.drives.push_back(c);
        }
        if (!cap.drives.empty()) {
            _o.report(proto::ReportBody{cap});
        }
    }

    // ── scrub ───────────────────────────────────────────────────────────────

    auto scrubber(std::uint8_t drive) -> ScrubScheduler& {
        auto it = _scrub.find(drive);
        if (it == _scrub.end()) {
            it = _scrub.emplace(drive, ScrubScheduler{*_o.scrub}).first;
        }
        return it->second;
    }

    auto scrub_step(clock::time_point now) -> void {
        if (!_o.scrub) {
            return;
        }
        for (auto& [drive, s] : _scrub) {
            const auto t = s.next(now);
            if (!t) {
                continue;
            }
            const auto it = _hosted.find(t->group_id);
            const auto found = it == _hosted.end() ? 0 : it->second.local->scrub(t->range);
            s.done(*t, found, now);
            if (found != 0) {
                const std::lock_guard lock{_stats_mu};
                _stats.scrub_found += found;
            }
        }
    }

    options_type _o;
    std::unique_ptr<raft_host> _host;
    std::unique_ptr<Gateway> _gateway;
    std::shared_ptr<Inbox> _inbox{std::make_shared<Inbox>()};
    std::atomic<bool> _running{false};
    std::atomic<bool> _stalled{false};
    std::thread _thread;

    std::map<std::uint64_t, Layout> _layouts;  // newest per volume
    std::map<std::uint64_t, Hosted> _hosted;   // by group id
    // Clones: the leader each source group was last seen with.
    std::map<std::uint64_t, std::uint64_t> _clone_leaders;
    std::map<std::uint64_t, Creating> _creating;
    struct Forwarded {
        std::uint64_t volume{0};
        std::shared_ptr<ForwardGroup> group;
    };
    std::map<std::uint64_t, Forwarded> _forwards;  // by group id (task 14)
    std::shared_ptr<RouteCache> _routes{std::make_shared<RouteCache>()};
    std::shared_ptr<ForwardStats> _forward_stats{std::make_shared<ForwardStats>()};
    std::vector<WaitingCopy> _copies;
    std::map<std::uint64_t, Connection> _sessions;  // by listener connection
    std::map<std::uint8_t, ScrubScheduler> _scrub;
    clock::time_point _next_suspect{};
    clock::time_point _next_status{};
    // Snapshot ops by op_id, the oldest first in _op_order.
    std::map<std::uint64_t, OpRecord> _ops;
    std::deque<std::uint64_t> _op_order;
    clock::time_point _next_progress{};

    // Handed to the host's factories during create_group().
    std::optional<std::pair<log_engine, std::shared_ptr<sink_type>>> _opening;
    std::shared_ptr<StripeGroup> _opening_group;

    mutable std::mutex _peers_mu;
    std::set<std::uint64_t> _allowed;
    std::map<std::uint64_t, proto::LayoutMember> _addresses;

    mutable std::mutex _stats_mu;
    ServerStats _stats;

    // Last, so destroyed first: the uploader threads use the rest.
    std::map<std::uint64_t, Upload> _uploads;  // by group
};

}  // namespace kythira::khold::node
