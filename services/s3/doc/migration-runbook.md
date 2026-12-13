# Migration runbook: co-located to the four-way split and back

`.kiro/specs/s3-compatible-storage/` Requirements 16 and 18.1. Every layer
moves while clients keep reading and writing, in either direction. This is
the order and the calls the container scenario
(`tests/docker/s3_path_scenario_test.cpp`, with `s3_path_load.py`) runs
under load in CI, killing one node of each layer on the way; follow it in
production.

## Before you start

- The index must be on Raft (`KYTHIRA_S3_RAFT_PEERS`) on every metadata
  node: evacuation needs it.
- Each node has an internal listener and a certificate with its layer
  identity ([configuration.md](configuration.md)). Make an operator
  certificate whose identity carries the `metadata` role
  (`kythira://s3/<cluster>/ops?roles=data`): only callers with it may use
  the admin routes.
- Admin calls are JSON over HTTPS to any metadata node's internal
  listener, under `/_kythira/s3/admin/v1/`:

  ```sh
  curl --cert ops.pem --key ops.key --cacert ca.pem \
       -H 'Content-Type: application/json' \
       https://s3-1:9443/_kythira/s3/admin/v1/placement
  ```

- Watch the clients' error rate throughout. A step is done when its check
  below says so and the error rate is back where it was.

## Co-located to the split

Start: three co-located nodes `s3-1..3` (every role), chunks co-located.

### 1. Blobs out (first)

Start the blob nodes (`b-1..3`, `KYTHIRA_S3_ROLES=blobs`) and move the
chunks onto them:

```json
POST placement
{"rule": "pool", "pool": "b-1@r1,b-2@r2,b-3@r3", "copies": 3, "write_quorum": 2}
```

The answer has `"moving": true`. Wait until `GET placement` answers
`"moving": false`; the leader's placement mover copies every chunk, and
reads find chunks on either map meanwhile. A blob node lost during the move
is fine: the mover and repair-on-read put the copy back when it returns.

The blobs go first because a front end without the metadata role uses its
metadata endpoints as co-located placement's replicas: split front ends
serve correctly only once the chunks are on the pool.

### 2. The stateless layers out

Start gateways (`KYTHIRA_S3_ROLES=gateway`, `KYTHIRA_S3_FRONT_END_ENDPOINTS`
naming the front ends) and front ends (`front_end`,
`KYTHIRA_S3_METADATA_ENDPOINTS` naming the metadata nodes,
`KYTHIRA_S3_BLOB_ENDPOINTS` the pool, the same `KYTHIRA_S3_DOMAINS`). Point
the clients' load balancer or DNS at the gateways. Gateways and front ends
hold no state: replace or restart them one at a time at any point, and a
gateway fails over to another front end while a call cannot have run.

### 3. Metadata out

For each co-located node, one at a time: start a metadata node
(`KYTHIRA_S3_ROLES=metadata`, `KYTHIRA_S3_RAFT_JOIN=1`, and
`KYTHIRA_S3_RAFT_PEERS` listing **every current member and itself**, or the
members cannot answer it), then move the replica:

```json
POST evacuate
{"node": "1", "replicas": 3,
 "targets": [{"id": "4", "raft": "s3-4:7000", "internal": "https://s3-4:9443"}]}
```

The node that takes the call passes it to the other members
(`"fan_out": true` is the default); the leader adds the target as a
learner, promotes it, hands leadership off if it held it, and removes the
old node. Each member keeps the job in memory, so check that every member
**and the target** hold it (`GET evacuate` on each answers a `job`, or
voters that already show the move). Send the call with `"fan_out": false`
to any that do not: a member that missed the pass-on cannot finish the job
if leadership moves to it. Wait until `GET evacuate` answers `"done": true`
with the target among the `voters` and the old node gone, then stop the
old node and go on to the next.

When the last co-located node is gone the cluster is the four-way split:
gateways, front ends, three metadata nodes, the blob pool.

## The split back to co-located

The same steps in reverse order.

### 4. Metadata in

Start co-located nodes (`s3-7..9`, every role, `KYTHIRA_S3_RAFT_JOIN=1`)
and evacuate each metadata node onto one of them, one at a time, as in
step 3. Then restart each new node, one at a time, with
`KYTHIRA_S3_RAFT_PEERS` and `KYTHIRA_S3_METADATA_ENDPOINTS` naming **only
the new members**: a sweeper lists every member's chunks, and a departed
metadata-only node answers 404 to a chunk listing, which the sweeper
counts as unreachable, so the move back in step 6 would never finish.
Stop the old metadata nodes.

### 5. The stateless layers in

Point the clients at the co-located nodes' API listeners, then stop the
gateways and front ends.

### 6. Blobs in (last)

```json
POST placement
{"rule": "co_located"}
```

Wait for `"moving": false` (about four and a half minutes for ten
thousand small objects in CI), then stop the blob nodes.

## When something goes wrong

- `POST placement` answers 409 while another move runs or the epoch moved:
  read `GET placement` and retry with the epoch you saw.
- `POST evacuate/cancel` stops an evacuation; the group keeps whatever
  voters it has, so check `GET evacuate` and evacuate again if needed.
- A placement move or evacuation that stops making progress is almost
  always a node the leader cannot reach: check that every name in the
  settings resolves from every node (container DNS can learn a new name
  late) and that the internal certificates verify.
- Never stop more than one metadata node at a time, and never stop an old
  node before its evacuation is `done`: the group needs its majority.
