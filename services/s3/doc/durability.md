# Durability and placement

`.kiro/specs/s3-compatible-storage/` Requirements 15 and 18.1. An object is
two things kept apart: its **metadata** (the bucket's entry for the key, the
version, its manifest of chunks, its headers and keys) in the object index
on Raft, and its **bytes** in content-addressed chunks on blob stores,
outside the Raft log. Raft carries kilobytes per object whatever its size.

## The write path

The front end cuts a body into chunks of 8 MiB (`data_path_options::
chunk_bytes`), seals each one under the object's data key
([encryption.md](encryption.md)), names it by the SHA-256 of what is
stored, and writes it to every node the placement names for that digest,
in parallel. A chunk counts once the write quorum of copies say it is
durable (fsynced, directory entry included); a chunk that misses its quorum
fails the request with `503 SlowDown`, which clients retry, and nothing is
committed. Only when every chunk has its quorum does the front end commit
the version to the index. A PUT is acknowledged after that commit, so an
acknowledged object has its index entry on a Raft majority and every chunk
on at least the write quorum of nodes.

The request does not wait for the copies past the quorum: they finish in
the background, writing from a copy of the chunk they own, so the slowest
node is off every PUT's latency ([layers.md](layers.md) measured it). That
changes no guarantee above, which was always the quorum's. A background
copy that fails leaves the chunk one copy short, the same as a disk lost
after the write; the sweeper's repair pass restores it (see below), and
the front end counts such copies (`background_copy_failures`). A read that
reaches a copy still being written skips it rather than "repairing" it.
Background copies hold at most 256 MiB of chunks per front end; past that
a PUT waits for all of its copies again, so a slow node slows writes
instead of filling memory. Stopping a node waits for them, up to
`KYTHIRA_S3_DRAIN_SECONDS`. `KYTHIRA_S3_WAIT_ALL_COPIES=1` restores waiting
for every copy.

A chunk written but never committed (a client that went away, a front end
that stopped mid-write) is named by no manifest. The sweeper finds such
chunks on two passes `KYTHIRA_S3_SWEEP_GRACE_SECONDS` apart and deletes
them, so nothing leaks and nothing in flight is taken.

## The read path

A read asks the chunk's copies in placement order and checks each answer
against its digest. A copy that is missing or corrupt is skipped, and once
a good copy is read the bad ones are rewritten from it (repair on read). A
node that does not answer is skipped but not rewritten, since its copy may
be fine. The sweeper also restores missing copies of live chunks in the
background, so a lost disk heals without waiting for reads.

## Placements

Both placements are one placement map with an epoch, kept in the index
(`s3_placement.hpp`), so moving between them is a change of map:

- **Co-located** (the default). A chunk's copies are the nodes holding the
  metadata replicas of the index group that owns the object. Three
  metadata replicas mean three copies; the write quorum is a majority, two.
  One kind of node does everything, which suits a small cluster.
- **Pool** (rendezvous). A chunk's copies are chosen from the blob pool by
  weighted rendezvous hashing of its digest, at most one copy per
  placement group until every group holds one, with the pool's copy count
  (`KYTHIRA_S3_BLOB_COPIES`, 3) and write quorum
  (`KYTHIRA_S3_BLOB_WRITE_QUORUM`, 2). Every node computes the same answer
  from the map alone, and adding or removing a blob node moves only the
  chunks whose top choices change. Groups are failure domains: name each
  blob node's rack or host (`id@group[:weight]` in `KYTHIRA_S3_BLOB_POOL`)
  so that one rack lost costs one copy of a chunk, never two.

How much a cluster survives:

| Lost at once | Co-located (3 replicas) | Pool (3 copies, quorum 2, 3+ groups) |
|---|---|---|
| one node | reads and writes go on | reads and writes go on |
| one group | (a group is a node) | reads and writes go on |
| two nodes | writes stop (no Raft majority); reads of committed objects go on while a copy answers | a new chunk whose three chosen nodes include both fails with `503 SlowDown` until one is back (the choice has no fallback); other writes and every read with a copy left go on |

## Moving between placements

`POST placement` on the admin route sets a new map at the next epoch, and
the metadata leader's placement mover copies every chunk to its new nodes
before the old map is dropped. While the move runs, writes go to the new
map and reads try the new map's nodes, then the old map's, so no object is
unreadable at any point. [migration-runbook.md](migration-runbook.md) has
the calls.

## Blob nodes on metal hosts

A blob node can run on a bare-metal `s3_storage` host or in an S3 service
VM on an antikythera storage host. Either way it is the same binary with
the same node id (the host's), and metal hands its host to S3 through the
host link (`s3_host_link.hpp`, run by the metadata leader):

- **Joining.** A host joins once its blob node has enrolled and answers
  with the host's id. It enters the pool only when metal says the host is
  `in_service`, as a new map, so the move gives it its share of chunks.
  Its placement group is metal's rack for the host and its domain the
  rack's power domain. Copies spread across power domains first, then
  racks, and a host runs at most one blob node, so two copies of a chunk
  never share a machine.
- **Cordons.** When metal cordons the host (or the host leaves service
  for any reason), its node is cordoned in the map at once, even during
  a move. A cordoned node takes no new chunks, from writes or from the
  sweeper's repairs, which go to the next node in the chunk's ranking. It
  keeps and serves what it holds, and nothing is released from it. If the
  cordon would leave fewer accepting nodes than the write quorum, writes
  ignore it rather than stop. Lifting a cordon is a new map, so chunks
  written elsewhere in the meantime are read through the old map until
  the move puts them back.
- **Drains.** A drain is a new map without the node, followed by the
  usual move. Metal polls until the move has ended. A drain that would
  leave fewer nodes than copies is refused; a forced one leaves the node
  cordoned and reports the chunks that stay short of copies. A `lost` or
  retired host leaves the pool the same way, and its chunks are copied
  back from the other copies.
- **Reboots.** Metal asks before a host is away for one reboot. S3 agrees
  when every chunk has a second copy and the other accepting nodes can
  still take a write quorum, and asks metal to wait while a move runs.

Co-located placement has no pool. A host running a co-located node is a
metadata member, and its drain is refused until it is moved with
`POST evacuate`.

The map codec writes the new fields only when a node has them, so a
cluster that does not use metal hosts writes what earlier versions read.

## Not here yet

Erasure coding would be a third rule whose copies are shards
(Requirement 15.5); callers of the placement see only "these nodes, this
quorum", so it slots in without changing them.
