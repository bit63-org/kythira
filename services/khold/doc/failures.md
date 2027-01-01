# Failure handling

What khold does on its own, what it reports, and what the controller
then does. Status names are hold wire v2's; fault kinds are
antikythera's `GroupFaultKind`.

| Failure | What the group does | Report | What the controller does |
|---|---|---|---|
| a data member is slow to answer (past the member deadline, 1 s) | the leader records it lagging and commits without it | `lagging`, later `caught_up` | replaces it if it stays lagging past the resync window (900 s by default) |
| a member's drive is slow against its peers (p99 over 4x the peers' median and over 2 ms, for 60 s) | a slow follower is held lagging; a slow leader hands leadership over | `fail_slow` | nothing by itself; an operator may `move_replica` |
| EIO on a write, a metadata write, an fsync or the log, or a full log device | the store is failed; a leader hands leadership to a data peer, then the member stops campaigning (it still votes) | `media_error` | replaces the replica (`store_failed`) |
| EIO or a bad checksum on a read | that block becomes suspect and the read is answered `repairing` (14); the leader copies the block from a clean member and settles it | none unless no clean copy exists | nothing |
| bit rot found by scrub (every replica read in full each 14 days, planned to finish in 70 % of that) | as a bad read | none unless no clean copy exists | nothing |
| every copy of a block bad for 2 s | the blocks are recorded lost: they read bad until written or zeroed, and rebuilds carry that | `checksum_unrepairable` | replaces the bad replica(s) |
| a drive full under overcommit | writes needing space answer `no_space` (13) | `no_space`; drive `full` in capacity | moves groups off the drive (`drive_full`) |
| a member crashes or restarts | Raft elects a new leader if it led; on restart the member re-checks every block past its apply mark against the log and marks what it cannot prove good as suspect, to be copied from a peer | group status | nothing if it comes back within the resync window |
| a server is silent to the controller | groups carry on; the data path does not need the controller; a layout change waits while the cut server leads its group (only a leader proposes it), or goes through the next leader | none (silence) | marks it `unreachable_from_controller` only; silence alone never replaces replicas, because the controller's own link may be the fault. Gateways and compute servers get a layout only once every group committed it, so they are never ahead of the members |
| a server or its host is lost for good | as a crash, for every group on it | none | after the operator's `declare_lost` (or `declare_host_lost` by metal host id; a service VM restart is only a node restart), replaces every replica on it, at most `max_rebuilds_per_server` (2) at once per source or target, groups with the fewest in-sync replicas first |
| a compute server is lost | the initiator's session dies | none | a new attachment gets a higher generation; groups fence the old one |
| a gateway-only node dies (split layout) | initiators reconnect to another gateway; a write whose forwarded answer was lost is answered `io_suspended`, never `not_leader`, because it may have applied | none | nothing |
| the controller's leader is lost, or the whole controller is down | nothing on the data path: I/O and failover continue | none | a controller follower takes over from the committed state; layouts already sent stay valid; attaches, detaches and replacements wait for it |

## Rebuilds

A replacement joins as a learner seeded from a group snapshot that
carries a changed-region map, then copies the regions it lacks a chunk
at a time (4 MiB, paced at 200 MiB/s), sparse: never-written regions
are not copied. Rebuilds yield to tenant I/O: a group that served a
guest read or write in the last 200 ms copies at 50 MiB/s instead, and
every group on one server shares a 400 MiB/s budget, so a server loss
that rebuilds many groups onto one server does not multiply the pace. The leader promotes it to a voter only when it is caught
up and reports no suspect blocks. The old replica's column stays reserved
until every member reports the new layout in sync.

## Known gaps

- A restart forgets that a block was suspect only because it was
  unreadable (an in-memory reason); the block is then treated as
  ordinarily suspect, which is safe but copies more.
- Two faults on the same group at once (a read error and a crash of the
  only other data replica) can leave a block suspect with no clean copy;
  khold answers `repairing` rather than stale data, and there is no
  operator step yet to accept the loss and re-enable I/O (an
  `EnableVolumeIO` equivalent).
