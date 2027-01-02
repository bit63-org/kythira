# Implementation Plan

Each task is one PR unless noted. Tasks marked **(antikythera)** land in
`bit63-org/antikythera`; the rest land here. khold depends on the
multi-raft host (hibernation, batching, load buckets), `membership-change`,
`non-voting-nodes`, `file-install-snapshot`, the service module interface,
the shared core pieces of `.kiro/specs/kinesis-independent-layers/`
(layer identity, route cache), and `ec2-compatible-api` task 1's overlay
port for antikythera's `src/proto/` (a task that needs one of these first
builds it to that spec's design).

Order: 1-5 first (2 and 3-5 in parallel); 6 and 7 need 3-5; 8 needs 2
and 7; 9-12 need 8; 13 needs 9 and 11; 14-15 need 13; 16-17 need 2 and
can start at once in antikythera; 18-20 need 11, 13 and 16; 21 needs
`ec2-compatible-api` task 9; 22 needs 13, 16 and 17; 23-24 need 13; 25
and 26 run alongside. Phase 2 (27-29) follows phase 1; within it 27a
then 27b, 27c, then 27d-27f in order, and 28a-28d after 27d (28a can
start at once). 30-31 close the spec.

## Phase 1: khold serves network volumes

- [x] 1. Module skeleton
  - `KHOLD` Kconfig option (default off), `services/khold/`, module
    number 12 in `module_numbers`, boundary list,
    `configs/ci_no_khold_defconfig`, `khold-module.yml` (Docker and
    rootless Podman, path-filtered)
  - Consume antikythera's `src/proto/` through the overlay port; a test
    reproducing its hold wire and report vectors byte for byte
  - Done: `vcpkg-overlays/antikythera-proto` pins antikythera after
    bit63-org/antikythera#117; `khold_proto_vectors_test` reproduces
    vectors 4 and 6-11. khold builds only where `std::expected` compiles
    (GCC 13+, Clang 19+), so the Clang 18 legs and clang-tidy skip it
    (`services/khold/README.md`)
  - _Requirements: 1.1-1.4_

- [x] 2. **(antikythera)** Hold wire version 2 and `VolumeLayout` codecs
  - `src/proto/hold_wire_v2.hpp` beside version 1: group ID and term in
    the header, `REDIRECT` with leader, endpoint and term, statuses
    `not_leader`, `no_space`, `repairing`, real `DISCARD` and
    `WRITE_ZEROES`, `hydrate` writes
  - `src/proto/volume_layout.hpp`: the signed frame of design "Layouts,
    authority and fencing", decoder rules (stripe width 1-64, five
    members per group, at most one witness, data members ≥ 1, unique
    attachments, `multi_attach` for more than one rw attachment)
  - Reports: `group_status`, `capacity`, `lagging` and `media_error`
    faults
  - Test vectors, fuzz targets, version 1 unchanged
  - Done in bit63-org/antikythera#117: the faults are a `group_fault`
    report kind (lagging, caught_up, media_error, fail_slow, no_space,
    checksum_unrepairable) rather than new volume fault kinds, so hold's
    exhaustive fault switch is untouched; vectors 6-11
  - _Requirements: 11.1, 11.2, 11.5, 16.3_

- [x] 3. Core: append sink on log persistence
  - A persistence-engine hook that hands a state machine an entry's
    payload at append time, before commit, and stores only the
    descriptor in the log; the durable point covers both
  - Unchanged behaviour for every existing state machine; a benchmark
    row shows append cost unchanged without a sink
  - Done: `include/raft/append_sink.hpp`, a persistence-engine adaptor
    (`append_sink_persistence`) rather than a change to `node`: reads
    rehydrate payloads through the sink, so the node, replication and
    `apply` see full entries; a barrier syncs the sink first; start-up
    recovery truncates descriptors whose payload a crash lost
  - _Requirements: 7.4_

- [x] 4. Core: witness voters
  - A member kind that votes and stores descriptors, never campaigns,
    never receives payloads; joint consensus and learner promotion
    handle it
  - Raft property tests: no election of a candidate behind the witness,
    no witness leadership under any schedule
  - Done: `cluster_configuration::witnesses()`, a subset of the voters
    carried in configuration entries and snapshots (omitted when empty,
    so stores without witnesses are byte for byte unchanged);
    `node::promote_to_witness` promotes a learner through the same joint
    path as `promote_to_voter`; a witness never starts an election,
    refuses TimeoutNow and transfers, never serves catch-up, and is sent
    descriptors only (`describing_append_sink::describe`)
  - _Requirements: 5.2_

- [x] 5. Core: commit predicates and lagging entries
  - Per-group commit predicate replacing "majority"; khold's predicate
    (majority, every non-lagging data replica, at least one data
    replica), `lagging(member)` and `in_sync(member)` entries, the member
    deadline, the `majority` option
  - Property tests with crashes and partitions at every step
  - Done: `raft_configuration::_commit_rule` (`majority`, the default,
    or `all_in_sync`) and `_member_deadline`; the lagging marks are
    `cluster_configuration::lagging()`, set and cleared by plain
    configuration entries the leader appends from the heartbeat tick, so
    they revert on truncation and ride in snapshots. Each index is judged
    by the configuration in force at it, so a write before a marker
    commits only with the marker. Reporting a lagging member to the
    controller (7.3) is the stripe group's, task 7
  - _Requirements: 7.1-7.3, 7.5, 7.6_

- [x] 6. Block store
  - Sparse data per replica on its assigned drive, meta with CRC32C per
    block, written bits, suspect ranges and the apply mark; punch for
    `DISCARD`/`WRITE_ZEROES`; `no_space` before append; EIO mapped to
    store failure (writes, metadata, fsync, log) or bad block (reads)
  - A file layer with crash and EIO injection; crash-consistency tests
    dropping unsynced writes at every step, mid-punch included
  - Done: `block_store.hpp` and `file_layer.hpp`. Writes land in place
    and become durable at `sync()` (data, then meta: two fsyncs per group
    commit); the store does not log intents, because the stripe group's
    log already names every range past the apply mark, so a torn block is
    reported bad and the group marks those ranges suspect (task 7). The
    apply mark and suspect ranges live in a double-slotted header;
    `add_suspect` is durable on return, `clear_suspect` at the next sync.
    The log device's own failure reaches the store through
    `mark_failed()`. ENOSPC on a write that passed `check_space` (a race
    with another replica on the drive) is a store failure, not
    `no_space`, since its blocks may be half written. Left to task 18: a
    hydrate fills any block not written, so a `DISCARD` that races the
    copier's read of the source needs the migration's ordering, not the
    store's bits, to keep the discard
  - _Requirements: 2.4, 4.1, 4.2, 4.5, 8.4, 9.3, 9.4, 20.3_

- [x] 7. Stripe group state machine
  - Append sink into the block store; apply; leader lease and ReadIndex
    reads; reads wait for overlapping uncommitted entries; suspect
    ranges and reconcile on election; layouts committed through the log
    with joint consensus; epoch, generation and term fencing; per-group
    QoS with the skew allowance
  - Done: `group_command.hpp` (the log's command codec: write,
    zero, hydrate, reconcile, layout) and `stripe_group.hpp` (column
    geometry, admission by epoch, generation and attachment, the QoS
    share with skew, membership steps toward a layout, lagging reports,
    the append sink into the block store, apply, read gates and the
    reconcile plan). Ranges of entries past the apply mark and of
    truncated entries become suspect durably; payloads re-read from the
    store after a restart carry the `restored` flag so receivers mark
    them suspect too; a new leader reconciles the union of its own,
    members' and pending ranges before it serves them. The payload
    window stays unbounded and a snapshot restore marks the whole column
    suspect until task 10's region copy. Layout signatures are checked
    by task 13's node. The leader lease is in the Raft core, opt-in
    through `raft_configuration::_read_lease` (off by default, so other
    modules are unchanged): a leader holds it while a majority of every
    voting set in force answered, at its term, AppendEntries sent within
    `election_timeout_min - clock_drift_bound`, and `read_state()` then
    serves without a heartbeat round (otherwise it is the ReadIndex round
    it always was, which is also what a hibernated group's first read
    gets). With leases on, voters refuse RequestVote itself, not only
    pre-votes, within `election_timeout_min` of hearing from a leader or
    of starting (the promise is not persisted), since a voter could grant
    a pre-vote, hear the leader, then get the real vote. A TimeoutNow
    campaign carries `request_vote_request::leadership_transfer` (on the
    wire only when set) and is granted past those promises; a leader that
    begins a transfer forfeits its lease for the rest of its term,
    because a late TimeoutNow can still start that campaign after the
    transfer gave up. Test: `tests/raft_read_lease_test.cpp`
  - _Requirements: 2.5, 2.6, 6.2-6.6, 8.1-8.3, 13.1_

- [x] 8. Simulation
  - `khold_sim`: simulated clock, network (loss, delay, reordering,
    symmetric and asymmetric partitions), disks (crash drops unsynced
    data, EIO, slow), clock drift within the bound; a reference
    initiator from antikythera's version 2 codecs; per-block
    linearizability (Wing-Gong), no lost acknowledged write, no two
    leaders serving reads, replica convergence at quiescence
  - First named cases: `leader_crash`, `follower_crash`, `witness_crash`,
    `all_crash`, `asymmetric_leader_cut`, `no_up_to_date_replica`
  - ctest runs a few hundred seeds in its budget; a nightly job runs more
  - Done: `services/khold/tests/khold_sim/`. One stripe group (two data
    replicas and a witness, read leases on) under real Raft nodes over
    the network simulator; guests speak hold wire v2 through
    antikythera's codecs and resend on `not_leader`, `io_suspended`,
    `repairing`, `throttled` and `stale_epoch`; faults are crashes with
    power loss (unsynced data dropped), stops and restarts, symmetric
    and one-way cuts, lossy links with latency, and initiator cuts. Each
    run checks Wing-Gong linearizability per block (the final reads are
    in the history, so a lost acknowledged write fails it), at most one
    lease holder, and byte-equal data replicas after healing. The six
    named cases run plus 200 random seeds by default
    (`KYTHIRA_KHOLD_SIM_SEEDS`, `KYTHIRA_KHOLD_SIM_FIRST_SEED`; about 2 s
    a seed). Deviations: time is real, not simulated, because the Raft
    core has no clock seam (it reads `steady_clock` and times out on the
    future backends' timers), so a seed fixes the workload and the fault
    schedule but not every interleaving, and clock drift is not
    injected; EIO and slow disks wait for task 10, whose leadership
    transfer lets a run with a failed leader store quiesce; no nightly
    job was added (scheduled runs need Clark). Guests never keep two
    writes to one block in flight, like the file systems they model,
    because a resent write may apply twice. Writing it found three gaps
    in task 7's recovery, fixed with it: a leader reconciled its own
    suspect blocks from its own content (now `ReconcilePlan::needs_peer`
    and `StripeGroup::copy_out` take them from an up-to-date member);
    entries pending before a restart were not marked suspect when later
    truncated or overwritten (recovery re-registers them, and an append
    at an existing index counts as a truncation); and a reconcile
    replayed after a restart cleared ranges that newer pending entries
    had made suspect. Recovery now checks each restored block against
    its newest descriptor's CRC and marks only mismatches
  - _Requirements: 20.1, 20.2_

- [x] 9. Gateway function, co-located
  - Sessions, `HELLO`, attachment checks, per-attachment QoS, splitting
    at stripe units, per-volume fair queueing, `REDIRECT`s only to layout
    members, in-process hand-off to led groups
  - Done: `gateway.hpp` and `local_group.hpp`. A session's first frame is
    `HELLO`, judged against the newest layout any local member of the
    volume applied, with the peer's server ID from its TLS certificate
    (task 13): initiators only for a current attachment of that server
    and its generation (`fenced` otherwise), gateways only if the layout
    names them, copiers only from servers it names; every answer to
    `HELLO`, refusals included, is a `hello_ok` frame, since `hello` is
    request-only on the wire. Requests must carry the session's
    attachment and generation; only copier sessions hydrate, and they do
    nothing else. Per-attachment token buckets take the volume's whole
    limit (gateway sessions are not charged again); the group adds its
    per-group share. A member that does not lead answers `not_leader`
    with a `REDIRECT` that names the leader only when the group's
    applied layout lists that server as a data member, else "unknown".
    Parts wait in a deficit round robin over volumes (256 KiB units,
    4 MiB quantum), tenant before background (copier hydrates now), with
    at most `max_in_flight` parts at the groups and `throttled` past
    `max_queued`. `RaftLocalGroup` is the in-process hand-off and the
    leader's data-path duties that the simulation used to stand in for:
    writes, zeroes and hydrates as log commands (`io_suspended` when the
    outcome is unknown), write CRCs checked on receipt (`checksum`),
    reads under the lease or ReadIndex gated on overlapping uncommitted
    writes and answered only in the same term, and the reconcile after
    an election with the leader's own suspect blocks fetched through a
    `PeerCopy` hook (task 13's node carries it over the wire; the
    simulation reads the peer). `split_at_stripe_units` is tested here
    and used by task 14's version 1 translation, since version 2
    initiators split for themselves. `khold_sim` now serves every guest
    through a real gateway per member, with HELLO and redirects
  - _Requirements: 11.3, 11.4, 13.1, 13.2, 14.2, 16.4_

- [ ] 10. Failure handling and rebuild
  - Store failure → stop acking, leadership transfer, `media_error`;
    fail-slow detection; region copy for lagging members (payload window,
    changed-region bitmap after compaction); learner rebuild streamed
    from disk with sparse ranges skipped; paced rebuild traffic;
    leadership transfer for moves; `evacuate`
  - Sim cases: every row of design "Failure cases" not covered by task 8,
    including `leader_eio_write`, `leader_eio_read`, `follower_eio`,
    `drive_loss`, `server_loss`, `slow_disk_*`, `controller_link_cut`,
    `controller_outage`, `log_full`
  - Measured: 1 TiB volume back to full redundancy after a server loss
    (loopback and, later, task 23's hardware)
  - _Requirements: 9.1-9.8, 10.1-10.6_
  - In progress. Done so far: store failure on a member (`media_error`
    report, `not_leader` to every part, leadership handed to the other
    data member, then `node::set_campaign_suppressed` so it never
    campaigns again while it keeps voting and replicating); a read that
    finds bad blocks marks them suspect, answers `repairing` and the next
    reconcile copies them from a peer (or, for a drive that only refused
    the read, re-reads the leader's own copy within the same term);
    writes to ranges under reconcile answer `repairing`; sim cases
    `leader_eio_write`, `leader_eio_read`, `follower_eio` and random
    `eio_read`/`eio_write` faults; fail-slow (the leader times its own
    syncs and its followers' data acknowledgements, holds a slow data
    follower lagging through `node::hold_lagging`, hands leadership over
    when it is slow itself, reports `fail_slow`; sim `slow_disk_follower`,
    `slow_disk_leader` and random slow disks); the payload window is
    bounded (256 MiB) and entries past it go out `restored`, so a follower
    behind it catches up by region copy (sim `follower_returns`); blocks
    suspect only because a read failed settle from any copy that reads
    clean. Rebuild is paced (4 MiB chunks at 200 MiB/s by default, only
    the chunk in flight gated for reads) and sparse: unwritten runs go
    as settling zeros with no payload (`command_flags::settles`). Group
    snapshots carry a changed-region map (newest writing index per
    64 MiB region; reconciles do not count), so a member installing a
    leader's snapshot marks only the regions written after its own
    applied index, and clears them again when Raft keeps its log past the
    snapshot (its entries there were the leader's); a discarded log marks
    the entries it had appended. Sim `follower_rebuilt_from_a_snapshot`
    runs with compaction on. Random runs keep compaction off: with it on,
    about one seed in a hundred ended with both data replicas suspect
    over a range (a member installs a snapshot while the other's rebuild
    of the same region is still running), which needs block-level change
    tracking or a leader that hands over while its own column is
    suspect. Membership follows the layout: the leader's
    `RaftLocalGroup` takes one `next_membership_step` at a time (learner,
    promotion, removal), promotes a data learner only once it holds the
    leader's log and has reported a clean column (the leader rebuilt
    what it reported), and hands leadership to a data voter that stays
    before the layout moves it away (`node::current_configuration` in
    the Raft core). Sim cases `follower_replaced`, `leader_moved`,
    `drive_loss` and `server_loss` move a replica to a spare server while
    writes run. The store records which suspect ranges are suspect only
    because a leader's read failed (header `unreadable` ranges, inside
    the suspect ones), so a member that crashes with such blocks still
    settles them from its own copy when the other copy is suspect too;
    random runs crash such members again. Sim
    `controller_outage` (the controller down through a leader and a
    follower crash: I/O and failover go on, its replacement and QoS
    change wait and run once it is back) and `controller_link_cut` (the
    leader cut off from the controller: a layout change waits, or goes
    through the next leader, and the guests are never told before the
    group commits it, because the controller now publishes to members
    first and to gateways and attachment servers once every group
    committed, as hold's master does). `evacuate` is the controller's
    `drain` (task 11), and metal asks for it through task 33. Rebuild
    yields to tenant I/O: a group that served a guest read or write in
    the last 200 ms reconciles at 50 MiB/s instead of 200, and a
    per-server budget (400 MiB/s, shared by every group the server
    hosts) bounds a server that rebuilds many groups at once
    (`rebuild_pacing.hpp`). `log_full`: a Raft log write that throws
    (the binary log engine on a full device) now fails the member's
    store through the append sink's `on_log_failure` hook, so it is
    handled as any store failure (`media_error`, leadership handed
    over); the sim models a log device that fills, sim cases
    `log_full_on_the_leader`, `log_full_on_the_data_follower` and
    `log_full_on_the_witness`. Left: the 1 TiB measurement on task 23's
    hardware.

- [x] 11. `khold_controller` and the test controller
  - Deterministic library: placement with failure domains, drives,
    reservations and overcommit watermarks; stripe width selection from
    capacity reports; layouts and epochs; attachments and generations;
    lagging and replacement ordering (fewest up-to-date first, spread);
    moves and drains; scrub scheduling; lineage key erasure hooks;
    export/restore; decisions reported before acting
  - `khold_testctl` drives clusters for CI, docker-chaos and harbor
  - Sim cases: `overcommit_full`, `compute_loss_fenced`, `stale_layout`
  - _Requirements: 2.3, 3.1, 3.2, 4.3, 4.4, 4.6, 5.1, 5.3-5.5, 6.1, 6.7, 9.6, 12.2, 13.3, 18.1, 18.2_
  - In progress. Done so far: the deterministic library's inventory and
    placement (`controller/placement.hpp`: leader budgets from capacity
    reports, width from the volume's limits grown until the leaders fit,
    failure domains, drives by reservation under overcommit and the
    watermarks) and the volume state machine (`controller/controller.hpp`:
    create, attach with generations, detach, grow, QoS, delete, lineage
    key erasure, decisions committed before acting, layouts per
    recipient resent until every group reports them applied, export and
    restore), and replacements: a replica whose store or drive failed,
    that its leader held lagging past the resync window, on a server
    declared lost or draining, asked to move, or on a drive above the
    refusal watermark (one group at a time) gets a newly placed
    replacement in the next layout; fewest in-sync data replicas first,
    at most one move per group and `max_rebuilds_per_server` per source
    or target, the old column reserved until every member reports the
    new layout in sync; silence alone only marks a server
    `unreachable_from_controller`. Sim cases `stale_layout` (guests'
    helm delivers layouts late; members answer `stale_epoch` until it
    does), `compute_loss_fenced` (the dead compute server's late writes,
    sent once every member applied the fence, are refused and never
    read back; a new attachment takes the next generation) and
    `overcommit_full` (the leader's drive fills: only writes needing new
    space fail, with `no_space`, and the replica moves to the spare).
    Scrubs are paced by each node per drive (task 12), not by the
    controller. `khold_testctl` (task 13) drives the container cluster
    in CI with layouts it signs itself, and `khold_testctl controller`
    runs the controller library itself (decisions commit at once,
    layouts signed into each server's layout directory, reports read
    from the nodes' report directories with the capacity fields
    `ak-khold`'s self-test would add, operator commands as files):
    `run.sh controller` places and attaches the volume and replaces a
    server lost for good under load, under Docker and Podman in CI. The
    controller publishes layouts to members first and to gateways and
    attachment servers once every group committed (found building
    `controller_link_cut`).

- [x] 12. Scrub
  - Every replica scrubbed at least every 14 days, paced, one per drive
    at once; repair from peers; `checksum_unrepairable` handling
  - Sim cases: `bit_rot`, `scrub_mends`
  - _Requirements: 8.4_
  - Done: `ScrubScheduler` (scrub.hpp) per drive hands out paced chunks
    of one replica at a time, oldest full pass first, at the rate that
    reads every column on the drive within 70 % of the period;
    `RaftLocalGroup::scrub` reads a chunk and marks what reads bad
    (unreadable on the leader, suspect on a follower, which the leader
    then rewrites from its copy). A block that reads bad on the leader
    and on every other data member for `unrepairable_after` (2 s) is
    recorded lost on every member by a settling zero flagged `lost`
    (store entry flag 2: reads fail, scrub and peer copies skip it,
    rebuilds carry it, a write or zero ends it); the leader reports
    `checksum_unrepairable` and reads of it answer `io_error`, that read
    only. A peer whose copy reads bad says so (`copy_out_checked`), as
    opposed to one that cannot vouch for a clean copy yet. Sim cases
    `bit_rot`, `scrub_mends` and `checksum_unrepairable`. The controller
    does not schedule scrubs: each node paces its own drives; the
    antikythera `scrub` volume op (an operator's extra pass) waits for
    task 13's node.

- [x] 13. `khold_node` and the co-located cluster
  - Daemon, `KYTHIRA_KHOLD_ROLES` (default `gateway,data`), TLS
    identities (storage CA certificates on antikythera, static in CI),
    controller keys, Raft traffic accepted only from layout members,
    `kythira_node` module registration, `/healthz` and `/metrics`
  - Container test of a co-located cluster under load, Docker and
    rootless Podman, wired by service name
  - _Requirements: 1.2, 2.2, 6.3, 14.1, 16.1-16.3_
  - Progress: the file contract with `ak-khold` (signed layouts in,
    reports out, antikythera task 17) is `node/file_contract.hpp`; group
    hosting from layouts (founding or joining by probing peers, restart,
    retirement, peer copies, suspect relay, reports, scrub) is
    `node/server.hpp` over `node/peer_wire.hpp`; the hold v2 TLS
    listener (peer identity from the certificate's server URI) is
    `node/hold_listener.hpp`, peer RPC over HTTPS on the hold port + 1 is
    `node/peer_https.hpp`, and `khold_node` runs as a `kythira_node`
    module (`cmd/khold_node/khold_module.hpp`, SIGHUP reloads TLS).
    `khold_testctl` (deferred from task 11) signs layouts, issues test
    certificates and drives an initiator load; the container test is
    `services/khold/docker/cluster/run.sh` (three nodes, two stripe
    groups, every member SIGKILLed and restarted under load), run by the
    khold Module workflow under Docker and rootless Podman.

- [x] 14. Split layout
  - Gateway-only nodes, layer identities (`khold` service, per-route role
    checks), route cache refreshed by `REDIRECT`s, layouts naming gateway
    endpoints, version 1 initiators served by translation
  - _Requirements: 14.1, 14.3-14.5_
  - Done: `KYTHIRA_KHOLD_ROLES=gateway` nodes host
    no replica and no Raft membership; for a volume whose layout names
    them as a gateway they serve each group through a `ForwardGroup`
    (`forward_group.hpp`), so admission, per-attachment QoS and fair
    queueing apply as for local groups, and each part goes to the
    group's leader over an internal hold v2 session with role `gateway`
    (`node/forward_link.hpp`: TLS 1.3 with the node's certificate, the
    member's certificate must name the server the layout lists, one
    pipelined connection per member, volume and epoch). Leaders come from
    a route cache that REDIRECTs naming data members of the group
    refresh; a failed session or an answer naming no leader moves to the
    next data member, and a part that runs out of tries answers
    `not_leader` with no leader. Layer identity is the server URI in the
    certificate checked against the layout's gateway list (members
    refuse a gateway HELLO from any other server). Every node now listens
    for hold v2 whatever its roles, since gateways reach data-only
    members there. `khold_testctl layout --gateway` and the container
    scenario's `split` mode. Version 1 initiators are served by
    translation (`v1_translator.hpp`): the listener frames both wire
    versions by the header's version byte, and a connection whose first
    frame is version 1 gets a translator that opens its own version 2
    initiator session on the gateway (so admission, QoS and fair
    queueing are unchanged), splits each request at stripe units and
    answers once every part has. The initiator's version 1 epoch is
    echoed, not checked: it is hold-side and means nothing to khold;
    fencing is by attachment generation. `not_leader`, `repairing`,
    `unknown_group` and `io_suspended` parts are retried for up to 5 s
    and then answer `io_suspended`; `no_space` answers `io_error`.
    `khold_testctl load --wire 1`; the split scenario writes through
    version 1 and reads back through version 2 and the other way.

- [x] 15. Migration tests: layouts and data role
  - Co-located → split → co-located with a stop and a reversal midway,
    under mixed load, checking Requirement 15.5
  - Replica move and node evacuation, leader and follower, both ways
  - docker-chaos: the full layout path killing one node per layer, on
    Docker and rootless Podman
  - Layouts done: khold_sim moves the volume co-located → split → back
    through a gateway-only node (named cases incl. a reversal before the
    guests' helm delivered the split and gateway plus leader kills while
    split; random runs mix in layout moves), and
    `docker/cluster/run.sh migrate` does the same with containers. Found
    on the way: a gateway that lost a forwarded write's answer gave up
    `not_leader` ("never applied"); it now answers `io_suspended`
  - Data role done: khold_sim moves the follower's and the leader's
    replica to the spare and back to the server it left, which rejoins
    with a wiped drive (`follower_moved_there_and_back`,
    `leader_moved_there_and_back`; one way since task 10). In one group
    evacuating a server is that move; the controller turning a drain
    into replacements is khold_controller_test's (task 11)
  - _Requirements: 15.1, 15.2, 15.5, 20.4_

- [x] 16. **(antikythera)** oar-blk initiator version 2
  - Stripe map, per-group sessions (or per-gateway), leader cache,
    redirects only to layout members, resend of unacknowledged parts,
    splitting at stripe units, `no_space` and `repairing` handling,
    virtio-blk discard and write-zeroes for khold volumes
  - Forward `take_faults()` to helm as `volume_fault` reports (also for
    hold volumes)
  - Done in bit63-org/antikythera#120: `KholdInitiatorCore` (no I/O) with
    one session per server capped at `max_sessions`, gateway rotation in
    split layouts, and `unknown_group` and `fenced` handled beside
    `no_space` and `repairing`; `HoldTransport` (mutual TLS 1.3, server
    URI checked against the layout), now shared with hold v1; layouts
    reach a live slot over MCTP `volume_layout`. Adds
    `VolumeFaultKind::checksum_mismatch`, which the hold master ignores
  - _Requirements: 3.3, 3.4, 4.2, 9.9, 11.3, 11.4_

- [x] 17. **(antikythera)** helm and inventory for khold
  - Storage role type `khold`: launch, `cert_request` with role `khold`,
    `VolumeLayout` relay and replay byte for byte, acknowledged reports
  - Inventory: storage link speed, per-drive capacity and measured
    IOPS and throughput from a short self-test at enrollment and on
    demand
  - Done in bit63-org/antikythera#121: `oar::Role::khold`, MCTP
    `self_test`, and helm keeping the newest layout per volume to replay
    to a role whose sideband reopens (and sending it to the previous
    epoch's roles so they learn they are out). The `ak-khold` role
    (`src/khold/`) launches `khold_node` with a file contract
    (`RUN_DIR/layouts/<volume>.vlay` in, `RUN_DIR/reports/*.rpt` out,
    SIGHUP on a new certificate) whose node side is task 13
  - _Requirements: 12.1, 16.1_

- [x] 18. Mirror migration, khold and controller side
  - Controller: prepare, mirror, copy, cut-over, stop and reverse as one
    committed state machine per migration; copier with progress marks;
    `hydrate` writes honoured by the block store's written bits
  - Sim cases: `mirror_source_failover`, `mirror_target_failover`,
    `mirror_cutover_leader_change`
  - Controller and copier done: `Controller::start_migration` /
    `copy_progress` / `copy_complete` / `stop_migration` /
    `hold_end_ready`, committed `MigrationRecord`s in the exported state,
    each khold end's layout published per state, `Transport::
    migration_changed` for the host (hold end, copier); `copier.hpp`
  - Sim done: `khold_mirror_sim_test` runs a khold-to-khold migration
    under load over two stripe groups with the real Gateway, groups and
    Copier, including `mirror_stopped_midway`. Copiers now read the
    source (the gateway let them only hydrate) and the groups admit a
    copier's attachment 0 only while their layout is a migration end
  - _Requirements: 15.3, 15.5_

- [x] 19. **(antikythera)** Mirror migration, oar-blk and hold side
  - oar-blk mirror backend (writes to both, reads from the source,
    cut-over on the new epoch)
  - hold as a mirror source and target: per-block written bits for
    `hydrate`, the copier's reads
  - _Requirements: 15.3_
  - Done (December 29, 2026) in bit63-org/antikythera#371 (hold:
    `SourceKind::mirror` targets reuse the unhydrated bitmap, guest
    writes clear it, kind none at cut-over forgets it; the hold volume
    master's `adopt_attachments`, `end_mirror` and `attach_copier`) and
    bit63-org/antikythera#372 (oar-blk's `MirrorBackend` wraps every
    network attachment and follows the khold ends' layouts;
    `AttachmentState::mirroring`), with the controller waiting for every
    initiator to report mirroring before the copy (kythira#1394)

- [x] 19a. **(antikythera)** Mirror migrations for storage VM attachments
  - Follow-up of task 19: an attachment served through the storage VM
    (oar-blk's `StorageRole` path on cardless hosts) follows a hold ↔
    khold move like a `MirrorBackend` attachment: the storage VM's
    volume opens the second end, mirrors, cuts over or stops the same
    way, and reports mirroring
  - Done (January 1, 2027) in bit63-org/antikythera#398: every storage
    VM network attachment's AK bdev sits on a `MirrorBackend`, driven by
    the same `NetworkConfigs::mirror_target` / `mirror_outcome` rules as
    oar-blk's `BlkRole`; the guest keeps the source's namespace size,
    trim and controller serial across a cut-over
  - _Requirements: 15.3_

- [x] 20. Migration tests: backends and protocol versions
  - hold → khold → hold, attached and detached, with a stop and a
    reversal midway, under mixed load, checking Requirement 15.5
  - Version 1 initiator through a gateway ↔ version 2 initiator direct,
    on re-attach, both ways
  - Protocol versions done: `docker/cluster/run.sh reattach` (version 1
    through the split layout's gateway, re-attached co-located under a
    new generation for version 2, then split again for version 1, the
    first generation fenced)
  - Backends done (December 30, 2026): `khold_backend_migration_sim_test`
    runs hold → khold → hold attached under load and detached, a hold →
    khold move stopped midway and then run again, and a move back to
    hold stopped midway, with both real control planes (khold's
    controller and antikythera's hold volume master, driven through the
    calls the master documents for a hold end, as the EC2 data layer
    will), real khold groups and copier, and an initiator that follows
    the layouts as oar-blk's `MirrorBackend` does. The hold data path is
    modelled (the primary's applied config decides who may write; a
    mirror target's per-block bits); the real one under a migration is
    task 22's harbor case. It found two controller bugs, both only with
    hold at the other end: a migration's delete of its khold end erased
    the lineage, destroying the key the hold end still used (antikythera's
    master did the same for its end: `Master::delete_migrated`,
    bit63-org/antikythera#383), and the layout that drops the attachment
    at a stop (hold → khold) or cut-over (khold → hold), which is how the
    initiator learns the mirror is over, went to members only, so the
    guest kept writing to a fenced end. `MigrationRecord` now commits the
    attachments it started with, and their servers hear every khold
    end's layout until the migration ends
  - _Requirements: 15.3-15.5, 20.4_

- [x] 21. EC2 module integration
  - Class → backend configuration (default `hold`); the EC2 data layer
    runs `khold_controller` beside the hold volume master on each volume
    group's leader over committed state; khold volumes skip the hold
    lease path; `DescribeVolumes` unchanged
  - _Requirements: 18.1, 18.3_
  - Done (December 28, 2026). Modules may not include each other, so
    the two meet in core: `include/raft/block_volume_backend.hpp` (the
    volume service's backend, moved out of `ec2_volumes.hpp`, plus a
    hosted backend's leadership, tick and report calls) and
    `include/raft/committed_records.hpp` (records changed one versioned
    batch at a time, the rule task 9's volume group already used).
    khold: `controller/hosted_controller.hpp` runs the controller on the
    leader, commits every decision and server registration as records
    (`controller/controller_records.hpp`) before anything it sent is
    released, rebuilds from the records on a failed or stale commit and
    on a new leader, maps EBS's 512-byte blocks, classes, QoS and
    refusals, and reports a volume serving once each stripe group has a
    leader (no leases). EC2: `EC2_VOLUME_BACKENDS` (`class=backend,...`,
    `ec2_volume_classes.hpp`), `ec2_volume_router.hpp` (new volumes by
    class, everything else by the backend that holds the volume, so a
    volume stays where it was created; a class change stays with its
    backend, which khold refuses since it would be a mirror migration),
    and the volume group keeps a record space per backend (command and
    snapshot version 2; version 1 reads as hold's). Tests:
    `khold_hosted_controller_test`, `khold_controller_records_fuzz_test`,
    `ec2_volume_router_test`. ec2_node composes them (ec2-compatible-api
    task 12a-3d, `cmd/ec2_node/ec2_khold.hpp`): the group's commit and
    read for khold's space, the fleet's reports, a transport that signs
    layouts into the recipients' outboxes for helm's link. Still left:
    `HostLink` over the hosted controller for task 33, and a link record
    for volume-deleted notices.

- [ ] 22. **(antikythera)** Interop and harbor
  - CI: real `InitiatorCore` version 2 against a real `khold_node`
  - harbor (tikhov, Clark's go): block-volume Requirement 15.3's
    scenarios on khold volumes, a leader disk EIO under load, and a
    hold → khold mirror migration under load
  - _Requirements: 2.1, 20.5_

- [ ] 23. Measurement
  - Rows for random 4 KiB read and write IOPS, sequential throughput,
    p50/p99 at queue depths 1 and 32, one volume and many, co-located
    and split, khold beside hold: loopback in CI; 1 GbE and 25 GbE
    hardware when ready (Clark's go per run)
  - Settle the default stripe unit (design open question 1) and the
    25 GbE `provisioned` case (one leader cannot carry it; `G` ≥ 3 can)
  - Loopback done: `khold_testctl bench`, `docker/cluster/run.sh bench`
    (co-located and split, on the khold Module job summary), first rows
    in `services/khold/doc/measurements.md`; many volumes at once (the
    queue-depth-32 rows on 4 volumes, `KHOLD_BENCH_VOLUMES`). Left: khold
    beside hold, hardware rows (Clark's go) and the two settlements,
    which need them
  - _Requirements: 12.3, 20.6_

- [ ] 24. Data path performance
  - Scatter-gather I/O with `io_uring` (fallback `preadv`/`pwritev`),
    kernel TLS with NIC offload where present, pipelined replication;
    before and after rows from task 23's harness
  - Done so far: the node loop wakes on posted work and ticks Raft at
    the end of each pass (QD1 random read p50 4.7 ms to 0.35 ms; rows in
    `services/khold/doc/measurements.md`); pipelined replication in the
    Raft core (`_max_appends_in_flight`, only behind full batches),
    which khold_node runs with 2 batches in flight. Left, waiting for
    the first 25 GbE rows (decided 2027-01-01): `io_uring` (needs an
    asynchronous apply path in the store, a `preadv`/`pwritev`
    fallback and `liburing` as an optional dependency) and kernel TLS
    (needs a socket-BIO stream instead of Asio's SSL stream, with a
    user-space fallback); the measurements doc has what each needs
  - _Requirements: 12.4_

- [x] 25. Documentation
  - `services/khold/doc/`: configuration, layers and sizing, striping and
    `G`, thin provisioning, overcommit settings and alarms, capacity
    reports, failure handling, migration runbooks, measured rows
  - _Requirements: 21.1_

- [x] 26. Parity table
  - `services/khold/doc/hold-parity.md`: every block-volume requirement
    and criterion, and every hold unit, simulation and harbor test,
    mapped to khold's equivalent and status; kept current by each task
  - _Requirements: 19.1_

## Phase 2: snapshots, hydration and re-striping

- [ ] 27. Snapshots
  - Crash-consistent cut: a volume-wide barrier (at most 100 ms) and a
    marker entry per stripe group; changed-chunk tracking per group;
    upload in image format v2 from the leaders; multi-volume cuts;
    deletion freeing unreferenced chunks
  - Split into 27a-27f (amendment 2026-12-28, design "Phase 2:
    snapshots")
  - _Requirements: 17.1_

- [x] 27a. **(antikythera)** Object store listing and deletion
  - `ObjectStore::list(prefix, after)` and `remove(key)`; S3
    ListObjectsV2 (response parsed strictly with ak::wire-style bounds, a
    fuzz target) and DELETE in `S3ObjectStore`; the loopback emulator
    answers both
  - `report.hpp` `group_status` entry: `unhydrated_chunks u32` in its
    reserved word (0 for an unsourced volume)
  - _Requirements: 17.1_

- [x] 27b. Port bump and snapshot geometry
  - `antikythera-proto` port at 27a's merge; installs `src/objstore/`
    (manifest, `ObjectStore`, `Fetcher`, `ChunkCache`, S3 client, SigV4,
    HTTP response parser) as sources the khold module compiles
  - `snapshot_geometry.hpp`: chunk size from `SU`, volume chunk ↔ group
    column chunk, column part codec (`KHPART`) with vectors and a fuzz
    target
  - _Requirements: 17.1_

- [x] 27c. Block store: changed chunks and frozen views
  - `changes` bitmap set by applied writes, zeros and reconciles (not
    hydrates), synced with `data` and `meta`; per-cut side files that
    preserve a pending chunk before its first change; crash tests at
    every bitmap and side-file step
  - _Requirements: 17.1_

- [ ] 27d. Stripe group cut and barrier
  - `CommandKind::cut` and `cut_done`; the leader's held
    acknowledgements; `VolumeOp` snapshot_prepare / commit / abort
    intake in `Server`, `op_outcome` reports; timeout release; sim cases
    for leader loss during a prepare and crash between marker and
    `cut_done`
  - _Requirements: 17.1_

- [x] 27e. Column upload
  - Leader reads the frozen view, hashes, `HEAD`/`PUT`s chunks, writes the
    part from the group's base, proposes `cut_done(ok)`;
    `snapshot_progress` reports; restart of an upload under a new leader
  - _Requirements: 17.1_

- [ ] 27f. Controller snapshots and deletion
  - Snapshot records in `ControllerState` (export/restore), single and
    multi-volume cuts, retry after abort, one cut per volume, upload,
    `Transport::assemble_manifest`, deletion and
    `Transport::sweep_lineage` (one per lineage, uploads wait);
    `khold_testctl` implements both against an S3 store; a container
    scenario snapshots under load (Docker and rootless Podman) and
    checks each snapshot against the blocks acknowledged at the cut
  - Part 1 (controller): snapshot records, the cut, abort and retry,
    uploads resent after partial failures, attempts, assembly and sweep
    requests, part floors and stored lineages in `ControllerState` and
    its records; nodes answer snapshot ops with a group bitmask, end an
    abort only once `cut_done(failed)` committed, and answer an upload of
    a cut a group already ended (`khold_controller_snapshot_test`)
  - Part 2: nodes take signed ops from an op directory (`OpInbox`) and
    upload to the stores in `KYTHIRA_KHOLD_SNAPSHOT_STORES`; the host's
    side as a library (`controller/snapshot_host.hpp`: manifest assembly,
    lineage sweep; `khold_snapshot_host_test`); `khold_testctl` runs it
    against an S3 stand-in (`khold_testctl s3`), and `run.sh snapshot`
    takes snapshots under load and checks each read back is one point in
    time of the load's writes (`snapshot-check`), then deletes one
  - Left: ak-khold must take `volume_op` from helm's sideband and write
    it to the node's op directory (antikythera); the production host is
    the EC2 module's volume group leader (with ec2-compatible-api task
    13); 27d's sim case for leader loss during a prepare
  - _Requirements: 17.1_

- [ ] 28. Restore, hydration and clones
  - Volumes from snapshots and public images, hydrated on first read and
    in the background through `hydrate` writes; fast snapshot restore;
    clones of the same lineage
  - Split into 28a-28d (amendment 2026-12-28, design "Phase 2: restore,
    hydration and clones")
  - _Requirements: 17.1, 17.2_

- [x] 28a. **(antikythera)** Layout source
  - `layout_flags::sourced` and the `source` section of `VolumeLayout`
    (kind, store, manifest name, chunk shift, rate, fast, source volume
    and cut); vectors; oar-blk's khold initiator ignores it; port bump
  - _Requirements: 17.1_

- [x] 28b. Block store hydration state
  - `hydration` bitmap created from the source manifest's holes;
    `hydrate` with `completes`; the read and zero wait rules' queries;
    `unhydrated_chunks` and `hydrated_bytes`; crash tests
  - Done: `BlockStore::enable_hydration` (the caller passes the starting
    bitmap: computing it from the manifest is the leader's, 28c),
    `read_waits_for`, `zero_waits_for`, `next_unhydrated`, progress
    counts; a `hydrated` command marks a range's chunks when it applies
    (at commit, never at append); group_status carries
    `unhydrated_chunks` (`khold_block_store_hydration_test`, with
    a crash at every step)
  - Left: `hydrated_bytes` has no field in khold's `group_status` entry
    (antikythera adds it with the volume `hydrated` state, 28d)
  - _Requirements: 17.1, 17.2_

- [x] 28c. Hydration on the leader
  - On-demand fetch for reads and zeros of unhydrated chunks, the
    background walker at `hydrate_mib_per_s / G`, `not_hydrated` for
    foreign-key sources, `read_cut` on the peer channel for clones;
    `group_status` progress; sim cases (leader loss mid-fetch, guest
    write racing a hydrate)
  - Done, part 1: RaftLocalGroup's read and zero waits, fetch through
    `RaftLocalGroupOptions::fetch_source`, `hydrate` entries then a
    `hydrated` entry once they commit, the paced walker, runs of source
    holes in one entry, `not_hydrated` and oar-blk's covering hydrate
    writes for foreign keys; a sourced layout turns hydration on with the
    source's chunk (also the snapshot tracking chunk now, matching
    SnapshotGeometry); node/hydration_source.hpp reads a group's column
    from a snapshot or image manifest (streamed, digests checked); sim
    cases restore_under_load, restore_leader_lost_mid_fetch,
    restore_guest_writes_race_hydration, restore_zero_waits_for_hydration,
    restore_under_another_key; khold_hydration_source_test
  - Done, part 2: `read_cut` on the peer channel (peer_wire.hpp): the
    source group's leader serves a chunk of an open cut's frozen view to
    clones' data members; Server::fetch_clone follows redirects to the
    leader; `CloneVolume` prepares a `clone` cut, whose frozen view reads
    chunks unwritten at the cut as zeros (node test
    a_clone_hydrates_from_the_source_cut, khold_block_store_cut_test)
  - Done, part 3: khold_node's fetch_source reads snapshot and image
    sources from the stores in KYTHIRA_KHOLD_SNAPSHOT_STORES
    (`HydrationSources`); the cross layouts came with 28d
  - Done, part 4: group snapshots carry the hydration bitmap, so a
    replica that catches up through one (new, or back after being away)
    keeps the chunks already hydrated; before, once elected it fetched
    them again and the hydrate refilled, on every replica, blocks the
    guest had zeroed (sim case
    restore_follower_back_after_hydration_keeps_zeros,
    khold_stripe_group_cut_test)
  - _Requirements: 17.1, 17.2_

- [x] 28d. Controller restores and clones
  - Create from snapshot, image or a clone cut; fast restore keeps the
    volume `creating` until hydrated; clone cut ends when every clone
    group is hydrated; volume `hydrated` state for the EC2 module;
    container scenario: snapshot, restore and clone under load, each
    read back against the snapshot
  - Done, part 1: `VolumeSpec::source` (a completed snapshot of the
    controller, under its own lineage or, foreign-keyed, another; or an
    image manifest), the layout's `source` section at the default or fast
    rate; `volume_health` adds up the leaders' `unhydrated_chunks` and
    latches `hydrated` once every group's leader reports none; a fast
    restore refuses `attach` (`hydrating`) and the EC2 module reports it
    `creating` (`block_volume_condition::_creating`, `_hydrating`); until
    hydrated, `create_snapshots`, `resize` and deleting the snapshot read
    from are refused (`khold_controller_snapshot_test`)
  - Done, part 2: clones (`VolumeSource::Kind::clone`): the clone is
    placed at the source's width and kept as a clone record
    (`clone_record_id`, the clone's unsourced first layout) through the
    snapshot cut machinery, prepared with `CloneVolume`; the clone's
    layout, naming the cut, commits with the record's move to `cloning`;
    each side's data members get the other's layout once per epoch while
    the clone hydrates; the cut is aborted once every clone group is
    hydrated or the clone is deleted, and the record goes; the source
    cannot be grown or deleted meanwhile; records encode the clone
    (`khold_controller_snapshot_test`)
  - Done, part 3: the container scenario (`run.sh snapshot`, after 27f's
    steps): the quiet volume is cloned and snapshot 4 restored while the
    source is overwritten; both read back the snapshot's pass during and
    after hydration, and a fast restore attaches only once hydrated. It
    found `CloneVolume` going out with replica generation 0, which the
    wire refuses, so no clone could start on a real node (now 1; the
    snapshot test transport encodes every op)
  - Done, part 4: snapshots of a volume still hydrating, as EBS allows:
    a cut records, when its entry applies, the chunks still to hydrate
    (`cutN/unhydrated`), and the upload fills the blocks never written
    in them from the source; the source snapshot, or a clone's source
    cut, stays until such a snapshot is done. Foreign-key sources still
    refuse (`hydrating`). A hydrated clone's layout may keep naming its
    ended cut: a replica added later gets the bitmap (28c part 4), so
    it never fetches from it (node test
    a_snapshot_of_a_volume_still_hydrating_takes_the_source_blocks)
  - Not covered: cloning a volume that is itself still hydrating stays
    refused (peer `read_cut` would need the same fill from the source)
  - _Requirements: 17.1, 17.2_

- [ ] 29. Re-striping
  - khold → khold mirror migration to a layout with a new `G` or `SU`;
    `ModifyVolume` beyond the current `G`'s ceiling triggers it
  - _Requirements: 3.5, 13.3, 17.3_

## Parity and retirement

- [ ] 30. Declare parity and migrate
  - Check Requirement 19.2 (every parity row met or waived by Clark,
    tests green in CI and harbor, 14 clean nightly simulation runs);
    switch every class's default backend to `khold`; paced, resumable
    bulk mirror migration of every hold volume
  - _Requirements: 19.2, 19.3_

- [ ] 31. **(antikythera)** Retire hold
  - With no hold volume left and Clark's go: remove the hold role, its
    store, its codecs' use in oar-blk, `ak_hold_master` and their tests;
    keep the version 1 codec only while any gateway still translates it
  - _Requirements: 19.4_

## Placements (amendment, 2026-12-08)

- [ ] 32. Placements of a khold node
  - Node reports its metal `host_id`; the controller library takes rack,
    spine and power domain from metal; one khold node per host enforced
    in placement; service VM restart handled as a node restart
  - Migration tests bare metal ↔ service VM through evacuate (with
    metal-host-lifecycle task 20); self-test inside the VM
  - **(antikythera)** `ak-khold` in a service VM over vsock (antikythera
    hull-host-agent task 12)
  - Dedicated-or-mixed flag, socket split and IOMMU mode from the host's
    helm reports (not the capacity report; design "Placements")
  - Done so far (controller library): servers carry the metal `host_id`,
    spine, placement kind and dedicated/mixed flag; the inventory refuses
    a second node on a host; members never share a host and prefer
    distinct spines; `declare_host_lost`. The host comes from the helm
    that carries the node's reports, with no report format change
    (decided 2027-01-01, design "Placements"); a re-registration that
    names no host or failure domain, as a restarted or failed-over helm's
    can, keeps the known ones in the inventory and the committed records.
    Left: the hosting service filling `host_id` from the reporting helm's
    host record once it registers khold servers; the self-test in the VM
    and `ak-khold` over vsock are antikythera's; the bare metal <->
    service VM migration tests wait for metal-host-lifecycle task 20
  - [x] 32a. The khold service VM image (the image hull task 12f boots):
    metal's service-vm kernel and init with `khold_node` and
    antikythera's `ak-khold` (`images/uki/build.sh --image service_vm
    --service-vm khold --ak-khold BIN --service-env FILE`). With the
    `khold` marker the init takes the host from hull's AKPV frame, needs
    no TPM and no boot node (helm enrolls the node through ak-khold),
    formats and mounts the drives hull passed, picks the storage address
    (the `KYTHIRA_KHOLD_VM_LINK_IF` interface's, else the first routable
    one `ip=dhcp` brought up) and runs `ak-khold --sideband vsock:2050
    --heartbeat ... -- khold_node`, the node's TLS files the ones
    ak-khold keeps and its layout and report directories ak-khold's.
    The bus addresses and EIDs, which must match helm.conf's `slot S
    vsock:1057 ...` line, and the controller keys are the image's
    service.env (`image_khold_vm.hpp`, measured into the host's PCR 13
    with the image). The init does not beat hull itself: ak-khold beats
    only while the node runs. The service VM kernel gains virtio-vsock,
    which the S3 image's heartbeat needed too. Checked by
    `metal_image_khold_vm_test` and `khold_vm_boot_check.py` (the Metal
    Module workflow's khold-vm job: QEMU with vhost-vsock, beats on port
    2051, a connection on 2050, the node's TLS with the certificate
    ak-khold keeps, placed in the initrd where helm's enrollment would
    leave it). Left for the release pipeline (none packs images yet):
    `ak-image-pack --host --kind service-vm --service khold`
  - _Requirements: 22.1-22.9_

## Metal's host link (amendment, 2026-12-28)

- [ ] 33. Evacuate for metal: khold's half of the host link
  - metal-host-lifecycle task 11 asks each owning service `join`,
    `refresh`, `drain` and `absence` (metal `service_link.hpp`) and
    expects `done`, `pending` or `refused`; khold answers from the
    controller library, finding a host's node by its `host_id` (task 32)
  - `refresh`: rack, spine and power domain into placement; every state
    but `in_service` cordons (place nothing new, move nothing); metal's
    `lost` declares the server lost; a lost server handed back returns
    only once nothing names it
  - `drain`: asks once, then polls; `refused` when a replica has no
    server that could take it (Requirement 10.6 with metal's 10.5); a
    replica with no other in-sync copy waits; a forced drain declares the
    server lost and answers `done` with every group it left degraded
  - `absence` (metal Requirement 12.3): every group keeps a majority of
    its voters and an in-sync data copy without the node
  - A composition root serves metal's wire (`POST /kythira-metal/v1/host`
    over mutual TLS) over this library: `khold_testctl controller` for
    the container tests and metal-host-lifecycle task 20b; the EC2
    module's (task 21) in production
  - _Requirements: 10.5, 10.6, 22.1, 22.6_
  - Done so far (controller library): `controller/host_link.hpp`
    (`HostLink`) and the controller's `cordon`/`uncordon`,
    `server_returned`, `drain_progress` and `absence`, cordons committed
    and exported; `khold_host_link_test`. The wire for tests:
    `khold_testctl controller --metal-listen` serves `POST
    /kythira-metal/v1/host` over mutual TLS (`cmd/khold_testctl/
    metal_link.hpp`, the module-adapter line in `boundary-allow.txt`) and
    `khold_testctl metal` plays metal's registry leader;
    `docker/cluster/run.sh evacuate` drains a member's host under load
    with no mismatch, then a second drain with nowhere to go is refused
    and cancelled. Left: the production listener with the controller in
    the EC2 module (task 21), and metal_node itself on the other end
    (metal-host-lifecycle task 20b)
