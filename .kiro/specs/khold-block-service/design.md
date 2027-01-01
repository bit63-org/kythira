# Design Document

## Overview

khold stores antikythera network volumes in Kythira Raft groups. Each
volume is striped over `G` **stripe groups**; each group is a Raft group
of two data replicas and a witness (`general`) or three data replicas
(`provisioned`), placed on different servers. The guest, oar-blk's
encryption, the controller's authority and the EC2 API are unchanged:

```
 compute server                               storage servers (khold nodes, helm storage role)
 ┌─────────────────────────────────┐
 │ guest ── virtio-blk ──┐         │          group g0: ┌ leader (data) ┐ ┌ data ┐ ┌ witness ┐
 │ oar-blk  XTS(K)       ▼         │  v2      ──────────►  block store   ─► store   ─► log only
 │   NetworkVolumeBackend v2       │ ─────┐   group g1:   ┌ data ┐ ┌ leader (data) ┐ ┌ witness ┐
 │   stripe map: LBA → group       │      └──────────────────────────►
 │   leader cache, per-group       │  ...     group gG-1 ...
 │   sessions, resend, CRCs        │
 └─────────────────────────────────┘          each node: gateway function (sessions, fencing,
          ▲ VolumeLayout, VolumeKey              QoS) + data function (multi-Raft host,
          │                                      block store, scrub, rebuild)
        helm ◄──── controller link ────► EC2 module data layer
                                          khold_controller (placement, layouts,
                                          reservations, replacement, migrations)
```

Split layout: initiators connect to gateway nodes instead, which forward
each part to the group leader over internal v2 sessions.

khold runs beside hold. The operator picks a backend per volume class,
volumes move between the backends while attached (mirror migration), and
hold is retired once khold reaches parity (Requirement 19).

## Key design decisions

### Raft groups instead of a primary-backup set

hold's primary-backup design needs an external authority for every
leadership change: a failed primary stays failed until the controller
notices (2 s detection), waits out the primary's read lease (up to
4.4 s) and publishes a new epoch through helm. That is also why a primary
whose disk fails is never replaced today: nobody inside the replica set
may decide it.

In khold, the members of a stripe group elect a leader among themselves.
Failover costs an election timeout (randomised 1-2 s by default) plus one
commit, with the controller not involved, and a data replica that sees
its own disk fail simply stops leading. The controller keeps what it
must own for safety and for the EC2 API: who the members are,
attachments and generations, keys, size and QoS (Clark, 3A).

### Striping

A volume of capacity `C` with stripe unit `SU` and width `G` maps byte
offset `x` to

```
unit   = x / SU
group  = unit mod G
offset = (unit / G) * SU + x mod SU      // within the group's store
```

so group `g` stores a sparse "column" of `C / G` bytes. Sequential I/O
moves to the next group every `SU` bytes, and random I/O spreads
uniformly. A request that crosses a unit boundary is split by the
initiator (or the gateway). With `SU` = 1 MiB and hold's 4 MiB part
limit, a large write becomes up to four parts on four groups.

**Choosing `G`.** Per server, the controller knows the storage link
speed and each drive's measured IOPS and throughput (Requirement 12).
For a class ceiling `(iops_max, mibs_max)` it computes each candidate
leader's budget: for throughput `link_out / max(1, data_replicas − 1)`,
because the leader sends each write to every other data replica and
serves every read from the same port, and for IOPS a share of its drive's
measured IOPS. A server's budget is shared by every leader placed on it,
so placement subtracts what earlier volumes reserved. It then takes

```
G = clamp(ceil(headroom × max(mibs_max / leader_mibs,
                               iops_max / leader_iops)),
          G_min, 64)
```

with `headroom` 1.5 and `G_min` 2 by default (two groups give rebuild
spread even when one would carry the load). `G` is fixed at creation;
changing it is a re-stripe (phase 2). Worked numbers, ignoring protocol
overhead:

| Link | Usable | `general` 1,000 MiB/s (leader sends ×1) | `provisioned` 2,000 MiB/s (×2) |
|---|---|---|---|
| 1 GbE | ~117 MiB/s | `G` 13+, and gp3's 125 MiB/s baseline alone needs 2 | `G` 52+, beyond hobby hardware: refused (Req 12.2) |
| 25 GbE | ~2,900 MiB/s | `G` 2 (`G_min`) | 4,000 MiB/s out of one leader is too much: `G` 3 with headroom |
| 200 GbE | ~23,000 MiB/s | `G` 2 | `G` 2; disks and CPU bound first |

The 25 GbE `provisioned` row is the case the benchmark task checks:
one leader cannot carry it, three or more can.

**Placement.** Stripe groups of one volume are placed so their leaders
land on different servers (preferred leaders, enforced by leadership
transfer when a server leads more than its share); data replicas and the
witness obey failure-domain rules (Requirement 5.3).

### Thin provisioning and reservations

Groups are created at `CreateVolume` but hold no data: the block store is
a sparse file, a never-written block reads as zeros with CRC 0, and
`DISCARD`/`WRITE_ZEROES` punch holes (whole file-system blocks; partial
blocks are written as zeros) and clear the blocks' written bits and
CRCs. Groups are not created lazily on first write: in a multi-attach
volume, an initiator that believes a group does not exist would answer
zeros locally while another attachment's write creates it, which breaks
linearizability for no gain (an empty group costs a few kilobytes and,
hibernated, no traffic).

The controller's placement accounts two numbers per drive:

- **reserved**: the sum of the replicas' shares (`C / G` each), checked
  against `capacity × overcommit_ratio`;
- **used**: physical bytes reported by the node.

With the default ratio 1.0, reserved ≤ capacity, so a write never meets
a full drive. With overcommit on, the controller watches used against the
warning (80 %) and refusal (90 %) watermarks: at warning it alarms; at
refusal it places nothing new there and moves groups off, largest
allocated first. If a drive still fills, the block store refuses writes
that need new space with `no_space`: the initiator fails that one
request with an I/O error (no retry; it is not transient), the volume
reports `warning` with reason `no_space`, and writes to allocated blocks
continue. `no_space` is checked before an entry is appended, so a
refused write never enters the log.

### The log carries descriptors; payloads are written once

A Raft entry for a write carries `(lba, blocks, op, CRC per block)` and,
on the wire only, the payload. On a data replica, appending an entry
writes the payload in place into the block store and the descriptor into
the log, then makes both durable together (one group commit per batch;
the multi-Raft host already batches fsyncs across groups). The witness
writes the descriptor only. Nothing is written twice.

Writing in place before commit is hold's model, and it needs hold's
answer to roll-back, here in Raft terms:

- **Reads wait for commit.** A read overlapping an uncommitted entry waits
  for it, so no read returns data that could still be rolled back.
- **Suspect ranges.** When a replica truncates entries (a new leader's
  log conflicts with its suffix) or restarts with entries past its
  durable apply mark, it records the LBA ranges of those entries as
  *suspect* in its block-store metadata, durably, before acknowledging
  anything else. Those ranges may hold bytes no committed entry wrote.
- **Reconcile on election.** A new leader collects the suspect ranges of
  its followers and the witness (the witness has the descriptors of every
  entry it truncated) together with its own uncommitted suffix, and
  before serving those ranges it re-proposes its own current content of
  their union as ordinary write entries. Every replica then holds the
  leader's bytes there, committed. Unacknowledged writes may be kept or
  lost, as in hold, but replicas always converge and nothing
  acknowledged is lost.
- **Torn writes.** A crash can tear a payload whose descriptor is in the
  log. On restart, ranges past the apply mark are suspect, CRC
  mismatches inside them are expected and repaired from the leader, and
  only mismatches outside them count as corruption.

The leader keeps recent payloads in memory (a bounded window, default
256 MiB per node) for followers that are slightly behind. A follower
behind that window catches up by **region copy**: the leader reads the
current content of every range written since the follower's match index
(from the descriptors still in its log, or from a changed-region bitmap
kept per member once the log is compacted) and sends it as `sync` entries
on the same ordered stream as new writes, as hold's `SYNC_DATA` does.

Log compaction: descriptors are kept until every non-lagging data
replica has applied them durably, and for lagging members until the
resync window ends, after which the bitmap stands in for them. Raft
snapshots are never byte images of the store; a learner receives the
store by region copy streamed from disk (`file-install-snapshot`'s
streaming sender, with sparse ranges skipped).

Core changes this needs, built as general multi-Raft features:

1. an **append sink** on the log persistence engine, so a state machine
   can take an entry's payload at append time, before commit, and the
   log stores only the descriptor;
2. **witness** voters: vote, store descriptors, never campaign, never
   receive payloads;
3. per-group **commit predicates**, so khold's commit rule (below) can
   replace "majority".

### Commit rule and lagging replicas

```
commit(i) ⇔ durable on a majority of voters
            ∧ durable on every data replica not recorded as lagging
            ∧ durable on ≥ 1 data replica
```

With all members healthy this is hold's rule (every in-sync replica has
it). When a data follower misses the member deadline (1 s), the leader
proposes `lagging(member)`; that entry commits on the remaining majority
(for `general`, leader plus witness), and from then on writes commit
without it. When it catches up, `in_sync(member)` restores it. The
controller is told in both cases and replaces a member still lagging at
the end of the resync window.

Why the witness keeps this safe: if the leader dies while the other data
replica is lagging, the witness's log holds entries the lagging replica
lacks, so Raft's election restriction stops the lagging replica from
winning. The group stops instead of serving stale data, and the volume
goes `impaired` (Requirement 9.8), which is exactly hold's "no in-sync
replica" case.

The converse needs one exception to that restriction. A witness is
usually a few descriptors ahead of the other data replica, because it
writes no blocks, so when the leader dies the surviving data replica
often lacks the last entries the witness holds. Those entries cannot have
committed: no configuration recorded that replica lagging. So a witness
votes for a data voter whose log is shorter than its own when, under
`all_in_sync`, neither its current configuration, nor the one in force at
its commit index, nor any configuration entry after that index records the
candidate lagging, the configuration is not joint, and the candidate holds
the witness's commit index. Without it the witness refuses for good and,
as it never campaigns, the group never elects again (found by the
"controller, one server lost" container scenario).

Holding the log is not holding the blocks, though. A data replica that
comes back behind the leader's log catches up by installing the leader's
snapshot or by region copy (`restored` entries): its log is whole at
once, but the regions it missed stay suspect until the leader's
reconcile rewrites them, and Raft's election restriction, which compares
logs only, would let it win if the leader died meanwhile. Elected, it
would need the old leader's copy of those regions, and when the old
leader comes back its own unfinished writes there are truncated to
suspect, so no copy could vouch for them. So a replica being rebuilt does
not campaign (it keeps voting and replicating, and refuses TimeoutNow):
the group waits for the old leader instead, which is hold's "no in-sync
replica" case again. After `rebuild_takeover_after` (30 s) with no
progress it campaigns anyway, recording lost what it cannot find, so that
a peer lost for good does not stop the group forever. Which regions are
being rebuilt is kept in memory; after its own restart a replica falls
back to recover_suspect alone. (Found by the co-located container
scenario, which kills and restarts each server in turn.)

`majority` (Requirement 7.6) drops the second clause for classes that
prefer tail latency over the extra copy; it is never the default.

### Reads, leases and hibernation

Reads go to the leader. An active leader serves reads under a leader
lease: it holds one while a quorum acknowledged its heartbeats within
`lease = election_timeout_min − drift_bound` (defaults 1,000 ms and
100 ms, so 900 ms), measured on monotonic clocks from when it sent them.
Followers do not vote for another candidate within the minimum election
timeout of hearing from a leader (check-quorum and leader stickiness), so
a new leader cannot exist while the old one's lease runs. A hibernating
group (multi-raft Requirement 5) has no running lease; its first read
does a ReadIndex round, which also wakes it. Follower reads are a later
option.

### Layouts, authority and fencing

The controller describes each khold volume by one signed frame:

```
VolumeLayout {
  magic "AKVLAY\0\0", version u16 = 1, key_id u16, server_id u64
  volume_id u64, epoch u64, lineage_id u64
  capacity_blocks u64, block_size u32, stripe_unit u32, stripe_width u16,
  commit_rule u8, flags u32           // multi_attach, io_suspended, impaired,
                                      // mirror_source, mirror_target, no_space_warning
  qos { iops, mib_per_s, burst_iops, burst_mib, group_skew_pct }
  timings { member_deadline_ms, election_min_ms, resync_window_s }
  groups [G] { group_id u64,
               members [] { server_id, endpoint [16], port, kind (data | witness |
                            learner), drive u8 } }
  gateways [] { server_id, endpoint, port }      // empty: co-located
  attachments [] { attachment_id u64, generation u32, server_id u64, mode u8 }
  mirror { peer_backend u8, peer_volume u64, phase u8 }   // during a migration
  source { ... }                                 // phase 2: snapshot, image or clone
  signature [64]
}
```

One frame per recipient server (its `server_id` is signed). The codec
lives in antikythera's `src/proto/` with the hold codecs. The size is
bounded by `G ≤ 64` and five members per group.

A khold node verifies the signature and the epoch order, then the leader
of each affected group proposes the layout into that group's log; a
change of voters goes through joint consensus (`membership-change`), a
new member joins as a learner (`non-voting-nodes`). The group applies the
layout at commit, so attaching, detaching and fencing are ordered with
the writes around them, and "generation fenced" means "every group of
the volume has committed a layout without it". Requests carry the layout
epoch, attachment and generation. A node that has applied a newer epoch
refuses the older one (`stale_epoch`, with the newer epoch in the
response), and one that has not yet applied the request's epoch holds
the request briefly and then answers `stale_epoch` too, so the sender
waits for its helm.

Lease grants from the controller do not exist for khold; the EC2
module's lease path keeps serving hold volumes only.

### Hold wire protocol version 2

Version 2 keeps version 1's frame discipline (fixed header with its own
CRC32C, strict payloads, block data as CRCs then blocks, no copies on
decode) and adds:

- `group_id u64` and `term u64` (the sender's last known leader term) in
  the header; version 1 fields keep their meaning;
- `REDIRECT` with `leader_server u64 | endpoint [16] | port u16 | term
  u64`, sent by any member that is not the leader;
- statuses `not_leader` (with a redirect payload), `no_space`,
  `repairing` (the range is being reconciled; retry shortly);
- `hydrate` writes from the mirror copier and phase 2 hydration, which
  fill only blocks whose written bit is clear;
- `DISCARD` and `WRITE_ZEROES` as real operations.

The initiator follows a redirect only to a member of the group in its
current signed layout, so a compromised node can delay it but cannot
steer it outside the group. Layout epoch, attachment generation and term
together fence: the epoch for membership and attachments, the generation
for detached compute servers, the term for stale leaders.

### Gateway and the co-located path

The gateway function terminates an initiator session: TLS 1.3 with the
storage CA's certificates, `HELLO` with the attachment and generation,
the per-attachment QoS buckets, splitting at stripe boundaries, and
per-volume fair queueing. Co-located (the default), each node's gateway
function hands parts for groups it leads straight to the group's
in-process interface; initiators open sessions to the leaders they need.

Split, the layout names gateway endpoints and initiators open one
session per gateway; the gateway forwards each part to the group leader
over internal version 2 sessions authenticated with layer identities
(`kinesis-independent-layers` Requirement 7), finding leaders through a
route cache that `REDIRECT`s refresh. Reasons to split: serving version
1 initiators (the gateway presents one primary endpoint per volume and
translates), moving TLS and splitting CPU off storage nodes, and keeping
storage nodes off the compute-facing segment. The cost is one extra
network hop per request and twice the gateway's bandwidth; the
measurement rows record it.

### Mirror migration between backends

Moving a volume from hold to khold (or back, or from one khold layout to
another) while attached:

1. **Prepare.** The controller creates the target volume (same lineage,
   key, size, block size) and publishes both layouts with `mirror` set;
   the target is fenced to the copier and the volume's attachments.
2. **Mirror.** The initiator holds both backends. Writes go to both and
   complete when both acknowledge; reads go to the source. A failure on
   either side fails the write as it would on one backend (retries,
   then I/O error at the deadline), so the guest never sees an
   acknowledged write that only one side holds.
3. **Copy.** A copier (a gateway function, or the controller's test
   copier) reads the source's allocated regions and writes them to the
   target as `hydrate` writes, which fill only blocks the guest has not
   written. A guest write that races the copy therefore always wins,
   whichever order the two arrive in.
4. **Cut over.** When the copy reports complete, the controller commits
   a new epoch in which the target is the only backend; the initiator
   moves reads and writes to it and drops the source session; the source
   is fenced (its generation retired), then deleted.
5. **Stop or reverse.** Until cut-over, dropping `mirror` returns to the
   source alone and the target is deleted; after it, the same procedure
   runs the other way.

Detached volumes skip step 2. hold needs the `hydrate` write it already
has (`HYDRATE` flag) and written bits per block, which its store keeps
per chunk; the hold side of this is an antikythera task.

### Failure detection inputs

- **Members**: Raft heartbeats and the member deadline. A follower that
  misses it becomes lagging; a leader that loses quorum stops serving
  reads at lease end and steps down at check-quorum.
- **Media errors**: the block store maps EIO on a payload write, a
  metadata write, an fsync or a log write to *store failed*: the replica
  stops acknowledging, transfers leadership if it leads (or simply stops
  heartbeating, so the others elect), reports `media_error`, and refuses
  every request with `not_leader` plus a redirect. EIO on a read of one
  block is a checksum failure and is repaired from a peer; repeated read
  errors past a threshold also fail the store.
- **Fail-slow**: each leader tracks its followers' durable-ack latency
  and its own fsync latency; a member whose p99 stays above `slow_factor`
  (default 4) times the median of its peers for `slow_window` (default
  60 s) is marked lagging (follower) or transfers leadership (leader),
  and is reported.
- **Initiator faults** go to helm and on to the controller (closing hold's
  `take_faults()` gap); they are evidence for the controller's view, never
  a trigger for a membership change on their own.
- **Server silence** to the controller starts the resync window only when
  the groups' other members also report the server unreachable; a server
  that only lost its controller link keeps its replicas.

### Running on antikythera

khold runs as a storage role that helm launches on storage servers, like
hold: on the storage segment, enrolled through `cert_request` (role
`khold`) for a certificate naming its server and storage endpoints, fed
`VolumeLayout` and `VolumeKey`-free control frames by helm's sideband,
reporting through helm's acknowledged report queue (`group_status`,
`volume_fault`, `capacity`). It uses no secure element and holds no key.
Outside antikythera (Kythira CI, docker-chaos), `khold_node` runs with
static certificates and a test controller.

**Placements (Requirement 22).** On antikythera the role runs on a
storage board or in a **khold service VM**: a VM hull starts from the
host's signed configuration, with the node's drives by VFIO and its own
storage VF, and `ak-khold` talking to helm over vsock
(metal-host-lifecycle Requirement 17, antikythera hull-host-agent
Requirement 11). On a `linux` host it runs on the Kythira host image.
Whatever the placement, the node is known by its metal `host_id`, and
placement spreads by host, rack, spine and power domain from metal's
records.

*Where the host comes from (decided 2027-01-01, open to change).* The
host is the one whose helm carries the node's reports: a khold node's
reports reach the controller only through the helm of the host it runs
on (on a storage board or in a service VM, through `ak-khold`), and helm
already reports that host's identity and socket split (`identity`,
`service_vm_state`). Whoever registers the node with the controller
fills `StorageServer::host_id` (and, from metal's records, rack, spine
and power domain) from that helm's host record, so no report format
changes. The option not taken: new `host_id`, socket split and IOMMU
fields in antikythera's `Capacity` report, filled by `ak-khold` (a
format change older helms refuse, a port `REF` bump, and a second copy
of what helm already says). The host must never change or go blank
because helm restarted or its standby took over: metal's host record is
keyed by the machine, not the helm guest, and a registration that names
no host, rack, spine or power domain keeps the known ones, in the
inventory and in the committed records (`Inventory::set_server`,
`HostedController::add_server`). A different non-zero host is a move
and is taken. A host carries at most one khold node, so a khold node and an
S3 blob store in service VMs on one host count as one failure in
both services' placement. Expected cost of the VM placement: a few
percent of IOPS and some interrupt latency from VFIO, kTLS NIC offload
only where the VF supports it, and the cores hull and helm keep; the
measurement goes in the documentation's measured rows.

Antikythera-side work: helm's role type and relay for `VolumeLayout`,
inventory capacity fields and the self-test, oar-blk's version 2
initiator, mirror backend and fault forwarding, hold's mirror source
side, and harbor scenarios. Those are listed as antikythera tasks below.

### Data path performance

- Payloads move by scatter-gather from the socket into the block store
  (`io_uring` with registered buffers where available, `preadv`/`pwritev`
  otherwise); CRCs are computed with the hardware instruction on the
  initiator and checked on the receive path without another copy.
- Kernel TLS (`SSL_OP_ENABLE_KTLS`) with NIC TLS offload where present;
  user-space TLS otherwise.
- Replication pipelines: the leader writes locally and sends to
  followers in parallel; followers ack after their group commit.
- Each node's groups are spread over its drives; one fsync batch per
  drive per tick (multi-raft batching).
- Hibernation keeps idle groups free; load buckets (`multi-raft-load-buckets`)
  report hot groups to the controller's placement.

### Durability model

Assume independent replica failures at rate λ per year (a drive plus its
server share; 2 %/year is conservative for enterprise NVMe) and a group
rebuild time `T`. Striping multiplies the number of groups per volume by
`G` and divides each group's rebuild size by about `G`, and rebuilds run
many-to-many, so `T` for a 1 TiB volume at 25 GbE is under 30 minutes
(Requirement 10.4).

- `general` (two data replicas): loss needs the second data replica to
  fail during the first's rebuild: per group ≈ 2λ² T / 8760, so per
  volume ≈ G · 2λ² T / 8760. With λ = 0.02, T = 0.5 h, G = 8:
  ≈ 3.7 × 10⁻⁷ per year (0.00004 %), well inside 0.1 %.
- `provisioned` (three data replicas): ≈ G · 6λ³ T² / 8760², negligible
  against 0.001 %.

Correlated failures (a rack, a power domain, a firmware bug) dominate
both in practice; failure-domain placement is the defence, and the
design states the numbers only for independent failures, as hold's does.

### Phase 2: snapshots (amendment, 2026-12-28)

khold builds block-volume Requirement 11 on its own stripe groups. It
reuses antikythera's image manifest version 2 and object keys unchanged
(`src/objstore/image_manifest.hpp`, `object_store.hpp`), so a khold
snapshot is a block-volume snapshot that oar-blk, hold and the EC2 module
already know how to name and read, and it reuses the `VolumeOp`
snapshot ops and the `op_outcome` and `snapshot_progress` reports
(`src/proto/volume_op.hpp`, `report.hpp`), sent straight to khold nodes
like layouts. hold's snapshots (block-volume tasks 21-22) stay unbuilt:
EC2 snapshots come from khold.

**Chunks and columns.** A volume's snapshot chunk size is
`min(1 MiB, SU)`, fixed when the volume is created (a volume restored or
cloned from a snapshot takes the snapshot's chunk size, and placement
gives it an `SU` at least that large). Both are powers of two, so every
chunk lies inside one stripe unit and therefore inside one stripe
group's column: each group snapshots its own chunks and no chunk needs
two groups. Chunk `c` of the volume is column chunk `c'` of group
`g = (c × chunk / SU) mod G`, and the mapping is the layout's.

**Changed chunks.** Every data replica keeps a `changes` bitmap (one bit
per column chunk) beside `meta`, set when an applied write, zero or
reconcile touches the chunk and durable at the same sync. Hydrate writes
(mirror copy and restore) do not set it: they put back what the base
already has. A new empty volume starts with no base and every written
chunk counts as changed; a restored or cloned volume starts with its
source as base and an empty bitmap. Because every replica applies the
same entries, every replica holds the same bitmap, so a leader change
loses nothing.

**The cut.** A cut is one consistent point across one or more volumes
(Requirements 11.1, 11.2):

1. *Prepare.* The controller sends `snapshot_prepare(cut, timeout)` to
   the server leading each stripe group of each volume (from the latest
   `group_status`). Each such leader stops acknowledging writes for that
   volume (it still appends, commits and applies them), then proposes a
   `cut` entry (`CommandKind::cut`, the cut ID and kind in the entry)
   into each group of the volume it leads, and answers
   `op_outcome(snapshot_prepare, ok)` once all of them have committed.
   Every snapshot op's outcome carries in `detail` the bitmask of the
   volume's group indices that answered `ok` (bit g = layout group g),
   so the controller knows which groups' leaders it reached and which
   groups a partial failure left done. A leader that is not leader (any more)
   answers `stale_epoch`.
2. *Commit.* When every group of every volume has answered, the
   controller sends `snapshot_commit(cut)`; leaders release the held
   acknowledgements. A missing answer at `timeout` (default 100 ms,
   Requirement 11.9), any refusal, or a group whose term changed during
   the prepare makes the controller send `snapshot_abort(cut)` instead; a
   leader also releases by itself at `timeout`. The cut is retried with
   a new cut ID after a back-off.

Writes acknowledged before the prepare reached their leader were
committed before its marker, so they are in. Writes issued after the
commit go after every marker, so they are out. Writes in between were
in flight and are in or out per group, which a crash could also give;
and no acknowledged write can depend on one that is out, because nothing
was acknowledged between the first marker and the release. The pause is
one controller round trip plus a commit: inside 100 ms on a healthy
cluster.

Applying a `cut` entry, every data replica of the group takes the
current `changes` bitmap as the cut's *pending* chunks (for a clone cut:
every written chunk), clears the bitmap, and starts a *frozen view* of
those chunks: before it applies anything that would change a pending
chunk not yet preserved, it copies the chunk's current blocks and
entries to the cut's side file (`cuts/<cut>/frozen`) and marks it
preserved. The frozen view of a chunk is the side file's copy if there
is one, else the live store. This is copy-on-write by the stripe group,
so it needs no reflink file system, and it costs space only for pending
chunks written during the upload. Every replica keeps the same frozen
view, so any leader can upload. A `cut_done(cut, outcome)` entry ends the
cut: the side file goes, and on failure the pending chunks are or-ed back
into `changes` so the next cut uploads them again.

**Upload.** `snapshot_upload(cut, store)` asks each group's leader to
upload its column. For each pending chunk in order it reads the frozen
view (CRC-checked as any read; a bad or lost block fails the upload with
`io_error`, and repairing a bad one from a peer's frozen view first comes
with the peer cut read that clones need), hashes the chunk,
`HEAD`s `lineage-<id>/chunks/<sha256>` and `PUT`s it if missing. A
chunk whose frozen blocks are all unwritten is a hole and is not stored.
It then writes the column's *part*
`lineage-<id>/parts/<volume>/<cut>/<group>`: the digest of every column
chunk, taking unchanged ones from the group's base. A group's base is
the part of the last cut this group completed, recorded by the
`cut_done(ok)` entry, so a snapshot that failed in another group still
leaves this group's part valid as the next base. For a restored volume
whose group has no part yet, the base is the source manifest's digests
for the column. Progress goes up as `snapshot_progress(uploading)`; the
leader proposes `cut_done(ok, part)` once the part is stored and answers
`op_outcome(snapshot_upload, ok)` when it commits. A new leader of a
group mid-upload starts the column again; the `HEAD`s make that cheap.

**Manifest.** When every group has answered the upload, the controller
asks its host (`Transport::assemble_manifest`) to read the parts,
interleave them in volume order and store the version 2 manifest
(lineage, parent = the volume's previous completed snapshot, block size,
chunk shift) at `snapshot_manifest_key`. Its SHA-256 is the snapshot's
name, committed with the snapshot as `completed`. The controller never
holds digests: a 1 TiB volume's manifest is 32 MiB. Version 2 allows
2^24 chunks (16 TiB volumes at 1 MiB chunks, a 512 MiB manifest;
antikythera #370), so a reader that must take any snapshot (khold's
restore, 28c) streams it with `stream_manifest` instead of holding it. The host is the
EC2 module's volume group leader in production and `khold_testctl` in
tests; it needs the store's credentials, khold nodes need them only to
write chunks and parts of the lineages they serve. A version 2 manifest
is always marked encrypted (the chunks are the volume's ciphertext under
the lineage key); its key ID names the lineage: the lineage ID
little-endian in the first 8 bytes and `khold-ln` in the last 8
(`lineage_key_id`), which a restoring reader maps to the lineage's key.
Both host requests are one library (`controller/snapshot_host.hpp`)
that each host runs against its `ObjectStore`.

**Deletion and garbage collection** (Requirement 11.8). Deleting a
snapshot deletes its manifest; then the controller asks its host to
sweep the lineage (`Transport::sweep_lineage`): list
`lineage-<id>/chunks/`, mark every digest named by a remaining manifest
or by a part that is still some group's base, delete the rest, and
delete parts that are nobody's base and named by no manifest being
assembled. One sweep per lineage at a time, and no cut of that lineage
uploads while it runs (the controller queues them), so a `HEAD` that
found a chunk cannot race its deletion. This needs `list` and `remove`
on antikythera's `ObjectStore` and the S3 client (ListObjectsV2, parsed
strictly with a fuzz target, and DELETE).

**Ops and stores on the node.** Snapshot ops reach `khold_node` the way
layouts do, as files: `ak-khold` (or `khold_testctl`) writes each signed
`VolumeOp` frame, through a temporary name and a rename, to
`<op dir>/<name>.vop`. The node scans the directory every 10 ms (its own
period, much shorter than the layout scan, because a cut holds the
group's acknowledgements from prepare until commit and every millisecond
an op waits is write latency), reads each file once in name order and
deletes it, and hands on only frames that decode, verify under a
controller key and name this server. An op is an instruction, not
state, so nothing is kept: the server answers a repeated `op_id` from
its answer cache instead of running it again, which also covers a crash
between reading a file and deleting it. The stores an upload may name
are the node's own configuration (`KYTHIRA_KHOLD_SNAPSHOT_STORES`, one
file per store ID in oar-blk's image store format, so one file serves
the writers and the readers); a store the node lacks fails the upload
as `store_failed`. `ak-khold`'s side (taking `volume_op` from helm's
sideband, checking it and writing it to the op directory) is
antikythera work.

**Several snapshots.** At most one cut per volume is between prepare and
`cut_done`; further `CreateSnapshot` calls queue in the controller in
order. A multi-volume cut waits until none of its volumes has one.

**Controller records** (task 27f). Each snapshot is a committed record
(`s/<id>` in the EC2 module's khold record space) that moves through
queued, cutting, uploading, completed, or failing and failed, and
deleting. The cut ID is committed (cutting, with the next free cut ID)
before any prepare goes out, so a new controller leader knows every cut
that might be open in a group: it aborts a cutting one and requeues it,
and resumes an uploading one. Prepare and abort go to each group's
current leader (the newest-term leader the status reports name), commit
to the servers that prepared. An abort counts only once every group
answered `ok`, which a node gives once its `cut_done(failed)` has
committed (or the group never had the cut), so no replica is left
keeping a frozen view. Uploads are resent to the current leaders after
a partial failure; a group that already ended the cut with its part
answers `ok` at once, and a second upload of a cut a group is still
uploading joins the first. Every failed round of uploads or assembly
costs one committed attempt; the last one (`max_upload_attempts`) fails
the snapshot, aborting its cut first. Op IDs are the cut, the volume's
index in its set, the op kind and the attempt (or abort round), so an ID
a node sees again always means the same op, and the `ok` it replays is
still true: a group never reopens a cut it ended. While a snapshot of a
volume is between its cut and its end, the volume cannot be resized
(the cut's geometry must hold), deleted or migrated.

A completed snapshot's cut becomes the volume's *part floor* (committed,
`f/<volume>`): every group's base is a part of that cut or a later one,
so parts below it are nobody's base. A lineage is *stored* (`o/<lineage>`)
from its first upload until a sweep has left nothing of it. A sweep
deletes the manifests of deleting snapshots, keeps those of completed
ones, keeps each existing volume's parts at or above its floor, deletes
every other part (all of a deleted volume's) and every chunk nothing
kept names. The lineage's key is erased only once it has no volume, no
snapshot and is not stored, so a volume deleted while its snapshots
remain keeps its lineage alive.

### Phase 2: restore, hydration and clones (amendment, 2026-12-28)

**Source.** A volume made from a snapshot, an image or another volume
names its source in its layout: a `source` section (flag
`layout_flags::sourced`) with the kind (`snapshot`, `image`,
`volume_cut`), the store, the manifest name, the chunk shift,
`hydrate_mib_per_s`, a `fast` flag, and for `volume_cut` the source
volume and cut. This is an antikythera codec change (`volume_layout.hpp`;
frames without the flag are unchanged, so existing vectors hold).

**Hydration state.** Each data replica of a sourced volume keeps a
`hydration` bitmap (one bit per column chunk, set = hydrated), created
with every chunk that the source holds as a non-hole unhydrated and
durable at sync. A hole in the source is hydrated from the start. A
chunk becomes hydrated when a `hydrated` entry naming it applies, which
the leader proposes after the chunk's `hydrate` entries (all-zero blocks
need none). Marking happens at apply, never at append: an appended
entry can still be truncated and its range reconciled from a leader
that never had the source's blocks, and a bit set then would vouch for
content that is gone; the existing `hydrate` rule
(fill only blocks never written) means a guest write that raced the
fetch always wins. Rules on the leader, before it appends:

- a read touching an unwritten block of an unhydrated chunk waits for
  that chunk's hydration (the leader starts it if nobody has), then
  reads;
- a zero (DISCARD, WRITE_ZEROES) touching an unhydrated chunk waits for
  the chunk's hydration first, because a zeroed block is unwritten and a
  later hydrate would otherwise fill it with old data;
- a write needs no wait.

**Fetch.** For `snapshot` sources under the volume's own key (an `image`
source is always foreign-keyed, the layout codec says so) the leader
fetches the chunk object itself (antikythera's `Fetcher`,
digest checked), cuts out its column's blocks, drops all-zero blocks
(they read as zeros anyway), and proposes the `hydrate` entries and
then the chunk's `hydrated` entry, which replicate to the other data
members like any write. For a
`volume_cut` source (a clone) it reads the corresponding column of the
source volume's frozen view from the source group's leader over the
peer channel (`peer_wire.hpp`, a new `read_cut` request answered only by
the source group's leader in its term). The clone's members learn where
the source's members are from the source volume's layout, and the
source's members learn who may ask from the clone's: the controller
sends each side the other's layout (28d). A source member answers
`read_cut` only to a data member of a layout naming its volume as a
`volume_cut` source, and only while it leads, naming the leader it knows
otherwise. A clone keeps its source's `G`,
`SU` and block size, so column `g` of the clone hydrates from column `g`
of the source; a clone into another shape is a clone then a re-stripe
(task 29). The source's cut stays open until every clone group reports
itself hydrated, then the controller ends it with `cut_done`.

**Foreign keys** (public images and a new `KmsKeyId`, Requirements 11.7
and 12.5). khold cannot re-encrypt, so the leader never fetches: a read
of an unwritten block of an unhydrated chunk is answered `not_hydrated`
(hold wire version 2 status), and oar-blk's `HydratingBackend` fetches,
re-encrypts and sends `hydrate` writes, which complete a chunk when they
cover it. A background walk runs only while attached, in oar-blk, as it
does for hold.

**Starting state and holes.** Every replica turns hydration on when it
applies the first sourced layout, with every chunk of its column
unhydrated: nothing on a follower reads the manifest. The leader learns
the holes as it fetches (a hole answer names how many holes follow) and
proposes one `hydrated` entry for each run, so a mostly empty source
costs a few entries, not one a chunk. A sourced volume's chunk, for
hydration and for snapshot tracking alike, is the source's chunk
(`chunk_shift`), which is what its later snapshots' geometry uses.

**Background walker.** For same-key sources each group's leader hydrates
its unhydrated column chunks in order from the start, paced at
`hydrate_mib_per_s / G` with one chunk of burst, skipping chunks already
hydrated. It runs attached or not. Progress (`hydrated_bytes` against
`total_bytes`) goes into `group_status` (antikythera adds the field),
and the controller adds the groups up into the volume's `hydrated`
state for the EC2 module (ec2-compatible-api task 13a).

**Fast restore** (Requirement 11.5). A `fast` source keeps the volume
`creating` in the controller, walked at the fast rate (default
1,000 MiB/s per volume), until every group reports itself hydrated; only
then can it be attached, so reads never wait. The controller keeps
`hydrated` in memory, not in its log: it sets it the first time every
group's leader reports no chunk left after applying a sourced layout,
and a later report (a replacement leader fetching its own copy) does not
clear it. A new controller leader learns it again from the next reports.
Until a restored volume is hydrated the controller refuses to snapshot
it (a frozen view reads unhydrated chunks as zeros), to grow it (the
bitmap covers the old column) and to delete the snapshot it reads from.

**Clones in the controller.** A clone is placed at its source's width
(the placement takes a fixed width) and kept, until its cut commits, as
a clone record among the snapshot records: its ID is the clone's volume
ID with the top bit set (snapshot IDs never have it), and it carries
the clone's first layout without the source section, whose cut ID is
not known yet. The record goes through the snapshot cut rounds (queued,
cutting; a failed prepare is retried with a new cut), with `CloneVolume`
as the prepare. When the cut commits, the record's move to `cloning` and
the clone's first layout, now naming the cut, commit in one decision, so
a cloning record always has its clone or had one that was deleted. While
the clone hydrates, each side's data members are sent the other's
layout once per epoch. Once every clone group's leader reports itself
hydrated, or the clone is deleted, the record goes `failing`, the cut is
aborted on every source group (the snapshot abort), and the failed
record is removed. Meanwhile the source cannot be grown (the clone keeps
its size) or deleted.

**Clones** (Requirement 11.6). A clone is a cut of kind `clone` on the
source (prepare and commit as above, no upload) and a new volume of the
same lineage with a `volume_cut` source. It is attachable at once: reads
of chunks not yet copied wait for one peer read. A clone cut's pending
set is every written chunk, and the source keeps preserving chunks the
guest overwrites until the cut ends, so a long clone of a busy volume
costs up to the volume's size in side files; the capacity report counts
side files as allocated. A chunk outside the pending set was unwritten
at the cut, so the frozen view reads it as zeros whatever the guest wrote
there since. On the wire the prepare is antikythera's `CloneVolume` op
(the controller's commit and abort are the snapshot ones); it carries no
timeout, so a node holds acknowledgements for a clone cut's commit for
its own `KYTHIRA_KHOLD_CLONE_CUT_TIMEOUT_MS` (100 ms).

**Crash safety.** `changes` and `hydration` are written with `data` and
`meta` and synced with them. Replaying entries past the apply mark
after a crash sets bits again, which is idempotent; a `cut` entry
replayed finds its side file and keeps the chunks it preserved, and
re-copies any chunk whose copy was not durable before it applies a write
to it. The block store's crash tests cover each bitmap and side-file
step.

## Failure cases

"Pause" is guest-visible I/O delay with requests held, not failed, while
they are within the 30 s deadline. Defaults: election timeout 1-2 s,
member deadline 1 s, lease 900 ms, resync window 15 min.

| Failure | Detected by | What happens | Guest sees | Test |
|---|---|---|---|---|
| Leader crashes | followers' election timeout | Data replicas elect; new leader reconciles suspect ranges, commits a no-op; initiators get `REDIRECT`/`not_leader` from any member, or time out and try the next member, and resend unacked parts | pause ≤ 3 s on that group only | sim `leader_crash` |
| Data follower crashes | member deadline | Leader commits `lagging`, writes continue; returns within window → log or region catch-up; else controller adds a learner elsewhere, promotes, removes | write pause ≤ 1 s + one commit | sim `follower_crash`, `follower_returns`, `follower_replaced` |
| Witness crashes | heartbeat | Both data replicas still form a majority; nothing pauses; controller replaces the witness | nothing | sim `witness_crash` |
| Leader disk EIO on write, metadata or fsync | block store | Store failed: replica stops acking and leading, reports `media_error`; election as for a crash; controller replaces it | pause ≤ 3 s | sim `leader_eio_write` (closes hold's gap) |
| Leader disk EIO on a read | block store | Treated as a bad block: repaired from a peer and served | nothing | sim `leader_eio_read` |
| Follower disk EIO | block store | Follower stops acking → lagging → replaced | write pause ≤ 1 s | sim `follower_eio` |
| Whole drive lost | many stores fail at once | Every replica on it as above, many groups at once; rebuilds spread many-to-many | pauses ≤ 3 s per affected group | sim `drive_loss` |
| Whole server lost | heartbeats; controller silence confirmed by peers | Every group it led elects; every replica it held is lagging, then replaced after the window or at once if the operator declares the server lost | pause ≤ 3 s per group it led | sim `server_loss` |
| Fail-slow disk or NIC | latency tracking | Follower marked lagging; leader transfers leadership; reported | brief latency, then normal | sim `slow_disk_follower`, `slow_disk_leader` |
| Server cut off from the controller only | controller silence, peers say reachable | Nothing changes in the data path; controller records `unreachable_from_controller`; replacement waits for the window | nothing | sim `controller_link_cut` |
| Controller down | — | I/O and failover continue; attaches, detaches and replacements wait | nothing unless an attach is pending | sim `controller_outage` |
| Leader isolated from its followers, reachable by initiators | check-quorum | Leader's lease expires (reads stop), it steps down; followers elect; initiators' requests to it get `not_leader` or time out | pause ≤ 3 s | sim `asymmetric_leader_cut` |
| Initiator ↔ leader partition, rest healthy | initiator timeout | Initiator retries other members, which redirect it back; requests older than 30 s fail; fault reported to the controller, which never acts on it alone | latency, then I/O errors for old requests | sim `initiator_cut` |
| Gateway crashes (split) | initiator timeout | Initiator moves to another gateway in the layout and resends | pause ≈ initiator timeout | sim `gateway_crash`, docker-chaos |
| Initiator holds an old layout | `stale_epoch` | Waits for its helm's newer layout; resends | pause | sim `stale_layout` |
| Compute server dies | controller | Generation retired in every group before attaching elsewhere; late requests `fenced` | guest gone | sim `compute_loss_fenced` |
| Power loss on all replicas of a group | restart | Descriptors past apply marks → suspect ranges; election; reconcile; no acknowledged write lost | pause until servers return | sim `all_crash` |
| Torn write | restart | Suspect ranges absorb expected CRC mismatches; repaired from the leader | nothing | store crash tests |
| No data replica holds every committed entry | election cannot succeed | Group refuses I/O; volume `impaired`, I/O suspended; `EnableVolumeIO` resumes from the most complete replica, recording possible loss | I/O errors after 30 s until an operator acts | sim `no_up_to_date_replica` |
| Latent bad block | read CRC, scrub | Repaired from a peer; unrepairable → `checksum_unrepairable`, replica replaced (follower) or leadership moved (leader) | nothing, or an error on that read | sim `bit_rot`, `scrub_mends` |
| Two overlapping faults on the data replicas (impaired) | reconcile | A block no copy can vouch for (each suspect: a truncated in-place write, a restart that could not check it) is recorded lost after `unrepairable_after` and reported as `checksum_unrepairable` | an error on reads of that block | sim `two_leaders_cut_off_in_turn` |
| Drive full under overcommit | block store | `no_space` for writes that need space; volume `warning`; controller moves groups off | I/O error on those writes only | sim `overcommit_full` |
| Raft log device full | log append | Treated as a store failure for that replica | pause ≤ 3 s | sim `log_full` |
| Clock jump on a leader | monotonic clocks | Leases use monotonic time; wall-clock jumps change nothing; drift beyond the bound is a configuration error the self-test checks | nothing | sim `clock_drift_bound` |
| Hibernating group woken by a read | ReadIndex | One quorum round before the first read | sub-millisecond to milliseconds | sim `hibernate_wake` |
| helm restarts on a storage server | — | khold keeps running; helm replays the newest layouts; reports are acknowledged so none is lost | nothing | unit + sim `helm_restart` |
| khold process restarts | peers | Reopens stores, suspect ranges from the log, rejoins as follower | pause if it led | sim `process_restart` |
| Mirror migration: source fails | initiator, copier | Source failover as for its backend; migration resumes; if the source becomes impaired the controller may cut over only once the copy is complete | as for that failure | sim `mirror_source_failover` |
| Mirror migration: target fails | initiator, copier | Target failover; copy resumes from its progress mark; on target impairment the migration is abandoned and the source stays | as for that failure | sim `mirror_target_failover` |
| Mirror migration: controller crash at cut-over | — | Cut-over is one committed epoch; the new leader republishes; initiators see either the mirror epoch or the cut-over epoch, never neither | nothing | sim `mirror_cutover_leader_change` |
| Compromised khold node | — | Can corrupt or withhold its groups' blocks (CRCs and XTS catch accidents, not tampering); cannot forge layouts or steer initiators outside the group | possible corruption, never disclosure | codec fuzzing, redirect tests |
| Compromised initiator | — | Group-side QoS (skew-bounded) and fair queueing; `ro` enforced in the group | — | QoS tests |

## Components

| Component | Location | Notes |
|---|---|---|
| Module, config, roles | `services/khold/cmd/khold_node/` | `KHOLD`, module 12, `KYTHIRA_KHOLD_ROLES` |
| Block store | `services/khold/include/kythira/khold/block_store.hpp` | sparse data per drive, meta (CRCs, written bits, suspect ranges, apply mark), punch, crash injection layer |
| Stripe group state machine | `stripe_group.hpp` | append sink, apply, layouts, fencing, reconcile, lagging, region copy |
| Gateway | `gateway.hpp` | sessions, QoS, splitting, v1 translation, route cache |
| Wire | antikythera `src/proto/hold_wire_v2.hpp`, `volume_layout.hpp` | consumed via the overlay port |
| Controller library | `services/khold/include/kythira/khold/controller/` | `khold_controller`, transport interface, export/restore |
| Test controller | `services/khold/cmd/khold_testctl/` | drives clusters for CI, docker-chaos and harbor |
| Simulation | `services/khold/tests/khold_sim/` | simulated clock, net, disks; reference initiator; linearizability checker |
| Core additions | `include/raft/` | append sink, witness voters, commit predicates |

## Error handling

| Status | Meaning | Initiator action |
|---|---|---|
| `not_leader` + redirect | another member leads | follow if the target is in the layout; else try the next member |
| `stale_epoch` | layout epoch mismatch | wait for helm's layout; resend |
| `fenced` | generation retired | fail the attachment's requests; report |
| `read_only` | `ro` attachment wrote | I/O error |
| `throttled` | QoS | back off per the bucket hint |
| `repairing` | range under reconcile | retry after a short backoff |
| `no_space` | drive full under overcommit | I/O error for that request |
| `checksum` | unrepairable block | I/O error for that read |
| `io_suspended` | volume impaired | retry with backoff until the deadline |
| `range` | outside capacity | I/O error |

## Testing strategy

- **Simulation** (`khold_sim`): khold nodes, the reference initiator and
  `khold_controller` on one thread and a simulated clock, with seeded
  network faults, disk crashes, EIO, slow disks, space exhaustion and
  clock drift. Each run records every guest operation and checks
  per-block linearizability (a register per block, Wing-Gong search, as
  antikythera's `hold_sim_test`), no lost acknowledged write, no two
  leaders serving reads, and convergence of all replicas after the run
  quiesces. Every row of "Failure cases" is a named case. ctest runs a
  few hundred seeds within its time budget; nightly runs thousands.
- **Block store**: crash-consistency tests that drop unsynced writes at
  every step, including mid-punch and mid-reconcile.
- **Codecs**: antikythera's vectors reproduced; fuzz targets in both
  repositories.
- **Migration paths**, each both ways with a stop and a reversal midway,
  under load: gateway added and removed (co-located ↔ split), data
  replica moved and node evacuated, hold → khold → hold mirror
  migrations attached and detached, v1 ↔ v2 initiator through the
  gateway. Plus a docker-chaos run of the full layout path killing one
  node per layer, on Docker and rootless Podman.
- **Antikythera**: real `InitiatorCore` v2 against `khold_node`; harbor on
  tikhov (Clark's go) with block-volume Requirement 15.3's scenarios on
  khold volumes, a leader EIO, and a mirror migration under load.
- **Measurement**: loopback rows in CI; 1 GbE and 25 GbE hardware rows
  when Clark's hardware is ready (his go per run); khold beside hold on
  the same machines.

## Later options

- **RDMA**: NVMe-oF over RoCEv2 between initiators and gateways or
  leaders, for 100-200 GbE where TCP and TLS cost too much CPU. Most
  25 GbE NICs (ConnectX-4 Lx and later) support RoCEv2, so Clark's
  hardware could test it. It needs switch configuration (PFC/ECN) and
  does not fit the rootless-container test rule, so it stays out of
  phase 1.
- **Follower reads** with ReadIndex, to spread read load within a group.
- **NVMe/TCP or NBD front ends** for hosts outside antikythera, over the
  same gateway.

## Open questions

1. Default stripe unit: 1 MiB (fewer parts, better sequential) or
   256 KiB (better spread of mid-size random I/O)? The design takes
   1 MiB; the measurement task decides.
2. Should the witness store per-block CRCs in its descriptors? Reconcile
   needs only ranges; CRCs would let a witness arbitrate a disputed
   block. The design leaves them out.
3. khold on a storage board or in a storage manager VM (block-volume's
   open question applies unchanged).
4. Should `G_min` be 2 or 4? More groups spread rebuilds further but cost
   more Raft groups per volume; 2 is the starting point.
