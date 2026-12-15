# Layers, sizing and capacity

## The layers

A khold volume has three layers, and each can run on its own servers or
share them (Requirement 14):

| Layer | Runs in | Sized by |
|---|---|---|
| gateway | `khold_node` with role `gateway` (every member in a co-located layout; dedicated servers in a split one) | sessions and network: each part crosses the gateway once more in a split layout |
| data | `khold_node` with role `data`: the stripe groups' data replicas and witnesses | drives (space, IOPS, MiB/s) and the leader's link |
| controller | its own Raft group (`include/kythira/khold/controller/`) | small: decisions and layouts, no data |

Co-located is the default and the fastest at low queue depth (one hop
fewer; see [measurements.md](measurements.md)). Split lets gateways scale
with compute and keeps the initiator's connections off the drive
servers. A volume moves between the two live
([migrations.md](migrations.md)).

## Volume classes and replicas

| Class | Data replicas | Witnesses | Ceiling | Multi-attach |
|---|---|---|---|---|
| `general` (gp3-like) | 2 | 1 (log only) | 16,000 IOPS, 1,000 MiB/s | no |
| `provisioned` (io2-like) | 3 | 0 | 64,000 IOPS, 2,000 MiB/s | yes |

Every class commits with the all-in-sync rule: a write is acknowledged
once every data replica the leader holds in sync has it, and a member
that misses the member deadline (1 s by default) is recorded lagging so
it cannot stall writes. A witness keeps the log's descriptors only, so it
needs log space but no column.

## Striping and the choice of `G`

A volume is cut into stripe units (1 MiB by default) dealt round-robin
over `G` stripe groups; each group is one Raft group with its own leader,
so `G` leaders share the volume's work. The controller picks `G` at
placement (`controller/placement.hpp`):

- Each storage server has a **leader budget** from its capacity report:
  throughput is 98 % of its link over `max(1, data replicas - 1)`
  (a leader sends every write to the other data replicas and serves every
  read on the same port), IOPS is half its healthy drives' measured random
  IOPS.
- `G = clamp(ceil(1.5 x max(MiB/s / leader MiB/s, IOPS / leader IOPS)), 2, 64)`,
  using the median remaining budget among servers that could lead; then
  `G` grows until the leaders fit (no server leads more of the volume's
  groups than `G` over the number of servers asks). A volume that no
  `G` up to 64 fits is refused.
- Every leader reserves the volume's limits over `G` from its server's
  budget, and QoS lets one group run up to twice its share
  (`group_skew_pct`, default 100 %) so a hot stripe is not throttled at
  `limit / G`.

Worked example, a `general` volume (1,000 MiB/s) with drives fast
enough that MiB/s decides:

| Storage link | Leader MiB/s | `G` |
|---|---|---|
| 25 GbE | 2,921 | 2 (the floor) |
| 10 GbE | 1,168 | 2 |
| 1 GbE | 117 | 13 |

Members go on distinct physical hosts (the metal `host_id` a node runs
on, whether bare metal, a storage board or a service VM) and, where the
inventory reports racks and power domains, distinct ones; a witness never
shares a rack or power domain with a data replica of its group. Among the
candidates left, a spine no member of the group uses yet comes first. A
host carries at most one khold node: the inventory refuses a second. On
a server, a replica goes to the drive with the least reserved.

Open questions the hardware rows settle (design open question 1): the
default stripe unit, and whether a 25 GbE `provisioned` volume needs
`G` of 3 or more.

## Thin provisioning and overcommit

A data replica reserves its column (`capacity / G`) on its drive but
allocates space only as blocks are written; `DISCARD` and
`WRITE_ZEROES` punch the space back. Per storage pool
(`PoolPolicy`):

| Setting | Default | Meaning |
|---|---|---|
| `overcommit_ratio` | 1.0 (off) | reservations may reach capacity times this |
| `warning_pct` | 80 | physical use at which a drive reports `warning` and the controller alarms |
| `refusal_pct` | 90 | physical use at which a drive reports `full`: nothing new is placed there and its groups are moved off (`drive_full` replacements) |

With overcommit on, a drive can run out of space before the controller
moves groups off it. A write that needs space the drive lacks is
answered `no_space` (hold v2 status 13), the member reports a
`no_space` group fault, and nothing already written is lost; the volume
is impaired until space is freed or the group moves.

## Capacity reports

Each node writes these through `ak-khold` to helm and on to the
controller:

- **capacity**, per drive: state (`ok`, `warning`, `full`, `failed`),
  capacity, allocated and reserved bytes, replicas on it; `ak-khold`
  merges in the self-test's measured read/write IOPS and MiB/s and the
  link speed. The node never sends capacity straight through.
- **group status**, per hosted replica: volume, group, layout epoch,
  term, applied index, member kind and state (leader, follower, learner,
  `store_failed`), lagging, drive and allocated bytes. The controller
  uses it to tell when a layout is applied and when a new replica is in
  sync.
- **group fault**: `lagging`, `caught_up`, `media_error`, `fail_slow`,
  `no_space`, `checksum_unrepairable` (see [failures.md](failures.md)).
