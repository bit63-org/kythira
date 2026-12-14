# Kythira Kinesis

Task 18 of `.kiro/specs/kinesis-compatible-streams/` (Requirements 8.4 and
15.4). This page covers running the Kinesis Data Streams-compatible service
and what to expect from it. The other pages in this directory go deeper on
one subject each; this one links to them.

## What it is

`kinesis_gateway_node` is a daemon that speaks Kinesis Data Streams' API.
Unmodified clients point their endpoint at any node of a cluster:

- the AWS CLI;
- the AWS SDKs, over JSON or CBOR;
- KPL;
- KCL 2.x, with the lease layer in [leases.md](leases.md);
- the Flink AWS connector's Kinesis source and sink (5.x).

Every node takes every call. A write is forwarded to the leader of its
shard's Raft group; a read is served from the receiving node's own replica.

A write has a deadline: twice `KINESIS_COMMAND_TIMEOUT_MS` (10 s by
default) after the node that took the call proposed it. No node submits
it after that, so a write held up on its way to the leader (a hung
connection, a node paused mid-election) can never land after the newer
writes a client made once it retried, which would undo an acknowledged
tag, retention, policy or lease change, bring back a deleted stream, or
put a duplicate record after later ones. When the node cannot tell
whether the leader took a write, it answers the error only once the
deadline and a 5 s clock allowance have passed, so such a failure takes
up to 15 s. Node clocks are assumed within 5 s of each other (NTP).

## The model

- **Streams and shards.** A stream is a catalog entry. A shard is a
  routing key in one of the cluster's Raft groups, not a group of its own,
  so a cluster with a few groups holds thousands of shards. Hash keys are
  routed by MD5, as on AWS.
- **Records.** Each record is proposed through its shard's group, and is
  stored once committed in the core record segment store, outside the Raft
  snapshot. Every replica writes byte-identical segments.
- **Sequence numbers.** They come from the shard's counter in the log, so
  they are dense, ordered and identical on every replica. See
  [sequence-numbers.md](sequence-numbers.md).
- **Resharding.** `SplitShard`, `MergeShards` and `UpdateShardCount` close
  parents and open children in one cross-group transaction. See
  [resharding.md](resharding.md).
- **Retention.** The leader trims sealed segments past the stream's
  retention, and can move older segments to S3. See
  [retention.md](retention.md).

## The clock assumption

`ApproximateArrivalTimestamp` comes from the shard leader's wall clock, and
never goes backwards within a shard. Run NTP or chrony on every node. A
leader whose clock runs ahead pulls later records' timestamps forward until
real time catches up; `AT_TIMESTAMP` iterators and `MillisBehindLatest` are
off by as much in that window. Order is never affected, since it comes from
sequence numbers. The details are in
[sequence-numbers.md](sequence-numbers.md#arrival-timestamps-and-the-clock-assumption).

## Compatibility switches

By default the service behaves as AWS does. An operator can relax five
behaviours for the whole cluster with `KINESIS_COMPAT` (`k=v,...`), and a
stream can override the cluster with a tag `kythira:compat:<switch>`:

| Switch | AWS value | Other value | What it changes |
|---|---|---|---|
| `throttling` | `on` | `off` | per-shard write and read rates, and fan-out pacing |
| `limits` | `aws` | `relaxed` | the 5 MiB `PutRecords` batch and the 10 MiB `GetRecords` page (64 MiB relaxed) |
| `count-limits` | `aws` | `relaxed` | the account's shard and on-demand stream counts, and 20 consumers per stream (1000 relaxed) |
| `iterator-lifetime` | `aws` | `relaxed` | shard iterators expire after 5 minutes (a day relaxed) |
| `id-format` | `aws` | `compact` | the printed form of sequence numbers and shard ids |

No switch changes an error code, message or status. An unknown switch or
value is refused when the tag is set, rather than ignored.

## Limits

| Limit | Value | Notes |
|---|---|---|
| Record | 1 MiB, data plus partition key | always |
| `PutRecords` | 500 records; 5 MiB | the count always (the model's bound); the size with `limits` |
| `GetRecords` | 10 000 records; 10 MiB | the count always (the model's bound); the size with `limits` |
| Writes per shard | 1 MiB/s and 1000 records/s | `throttling`; enforced by the shard's leader |
| `GetRecords` per shard | 5 calls/s, 2 MiB/s | `throttling`; enforced per node |
| `GetShardIterator` per shard | 5 calls/s | `throttling`; enforced per node |
| Fan-out per consumer and shard | 2 MiB/s | `throttling` |
| Open shards per account | 500 in us-east-1, us-west-2 and eu-west-1; 200 elsewhere | `count-limits` |
| On-demand streams per account | 50 | `count-limits` |
| Consumers per stream | 20 | `count-limits` |
| Tags | 50 per stream or consumer | always |
| Resource policy | 20 KiB | always |
| Retention | 24 hours to 365 days | always |
| Shard iterator | 5 minutes | `iterator-lifetime` |
| Subscription | 5 minutes | always |

Read limits are kept per node, since any replica serves reads. A client
that spreads its reads over N nodes can read up to N times a shard's rate.
The per-account control-plane call rates (for example `DescribeStream` at
10 per second) are not enforced. See [throughput.md](throughput.md).

## Lease backends by KCL version

KCL coordinates its workers through a lease table, which KCL keeps in
DynamoDB. These are the choices:

| Lease backend | KCL 2.x | KCL 3.x |
|---|---|---|
| Kythira's native lease layer (`java/kythira-kcl-leases`) | yes, tested against 2.7.4 | no: KCL 3.x reaches DynamoDB directly for more than leases |
| Kythira's DynamoDB-compatible API | yes, tested against 2.7.4 | yes, tested against 3.5.4 |
| DynamoDB Local | yes, tested against 2.7.4 | yes, tested against 3.5.4 |
| AWS DynamoDB | yes, run against AWS with 2.7.4 | yes, run against AWS with 3.5.4 |

Both polling and enhanced fan-out work with the native lease layer. With
a DynamoDB backend KCL's own lease management runs unchanged, pointed at
that endpoint. See [leases.md](leases.md) for installing the lease layer
and for the DynamoDB backends, and [fan-out.md](fan-out.md) for enhanced
fan-out.

## Deploying

### A cluster

Run one `kinesis_gateway_node` per host, three or five of them. Each needs:

- its Raft identity and peers: `KYTHIRA_NODE_ID`, and `KYTHIRA_PEERS` as
  `id=http://host:port,...` listing every voter, itself included;
- a data directory on a local disk, `KINESIS_DATA_DIR`, for the Raft state
  and the record segments;
- the API listener, `KINESIS_LISTEN` (`0.0.0.0:4567` by default), with
  `KINESIS_TLS_CERT` and `KINESIS_TLS_KEY`;
- access keys, `KINESIS_STATIC_KEYS_FILE`, one line per key:
  `id secret account name role`, where the role is `read-only`,
  `read-write` or `admin`;
- a secret the gateways share, `KINESIS_FORWARD_SECRET` or
  `KINESIS_FORWARD_SECRET_FILE`, which signs forwarded writes and, unless
  `KINESIS_ITERATOR_KEYS_FILE` names keys of their own, shard iterators.

`--help` lists every setting, and `--check-config` prints what the
environment resolves to. Set `KYTHIRA_SHARD_CUTS` to split the key space
into several groups from the start. `k/` puts the catalog in one group and
every shard in another.

### Networking

- **The API.** Clients reach every node's API listener. Nodes reach each
  other's API listeners too, for forwarded writes and segment fetches:
  `KINESIS_PEER_GATEWAYS` maps each node id to its address when it is not
  the Raft host with the same port. `KINESIS_PEER_CA` names the CA that
  signed the peers' certificates.
- **Raft.** Raft RPC is plaintext. Keep it on a private network, and set
  `KYTHIRA_ALLOW_PLAINTEXT_RAFT=true` to say so when it is not on
  loopback.
- **HTTP/2.** The API listener also speaks HTTP/2, which the Java SDK
  uses for `SubscribeToShard`: through ALPN over TLS, or with prior
  knowledge in plaintext. A load balancer in front must pass HTTP/2
  through.
- **Plaintext.** `KINESIS_ALLOW_PLAINTEXT=true` serves the API without
  TLS. It is for tests: signatures and data cross the network in the clear.

### Optional features

| Feature | Settings | Page |
|---|---|---|
| Prometheus metrics on `GET /metrics` (unauthenticated) | `KINESIS_METRICS=true` | [tags-policies-metrics.md](tags-policies-metrics.md) |
| Encryption at rest | `KINESIS_KMS=local` with `KINESIS_KMS_PASSPHRASE[_FILE]`, or `KINESIS_KMS=aws` with `KINESIS_KMS_REGION` and AWS credentials | [encryption.md](encryption.md) |
| Tiering to an object store | `KINESIS_TIER_AFTER_HOURS` (or `_MS`), `KINESIS_TIER_PROVIDER` (`s3`, `azure-blob`, `gcs`, `oci-objectstorage`, `oss`), `KINESIS_TIER_BUCKET`, `_PREFIX`, `_ENDPOINT` | [retention.md](retention.md) |
| Disk floor | `KINESIS_DISK_FLOOR_BYTES` (1 GiB by default, 0 turns it off) | [retention.md](retention.md) |
| Layer roles | `KINESIS_ROLES`: a subset of `gateway`, `front_end`, `data`, `segments` (all four by default). `data,segments` is a voter that serves only its peers and answers clients with a 404 naming its roles. With `KINESIS_SEGMENT_NODES` (`id=host:port[@placement-group],...`), `segments` alone is a segment node holding the volumes placed on it, and a data node without `segments` keeps its record segments in its volume there (one per replica, on distinct segment nodes, writes fenced by epoch, calls signed with the forwarding secret). The catalog records each volume (`\0meta/kinesis/volumes/<node id>`); a data node whose volume stops answering stops applying, reports itself unhealthy and hands leadership of its groups to another voter, so they keep serving on the rest of their quorum; when a segment node stays silent for `KINESIS_VOLUME_REPLACE_AFTER_MS` (a minute by default), the catalog leader moves its volumes to another segment node at the next epoch, and the data node saves the new assignment, reports itself unhealthy and restores into the new volume when restarted. `kinesis_gateway_node --admin GET volume` on a data node shows the volume it opened, whether it answers, whether it moved, and the catalog's record for every replica; `GET node` shows a data node's roles, groups and segments, and `GET cluster` every data node, each segment node's room and the volume assignments. A front end sends the client's request id with each data-layer call (`x-kythira-request-id`), so a failed call is logged on both sides with `[request <id>]`. `gateway,front_end` with `KINESIS_DATA_NODES` (`host:port,...` of data nodes' internal listeners) is a front end that holds no replica: it serves the whole API, the Lease API and `SubscribeToShard` over the data nodes' data-layer API, needs the forwarding secret but no data directory, and `KYTHIRA_PEERS` may leave it out. `gateway` alone with `KINESIS_FRONT_ENDS` (`host:port,...` of front ends' listeners) is a gateway that verifies each call (SigV4, framing, STS `GetCallerIdentity`) and hands it to a front end chosen by shard or account affinity, retrying the next one only when the call cannot have run; `SubscribeToShard`, the Lease API and `/metrics` go the same way. Any node with `front_end` serves gateways, so `front_end` without `gateway` serves only them. A gateway drains on SIGTERM or a signed `POST /_kythira/kinesis/v1/drain`: it stops accepting, ends event streams with `InternalFailureException` and lets calls finish for `KINESIS_DRAIN_TIMEOUT_MS`. Other sets are refused at start until the rest of the independent-layers spec lands | [independent-layers.md](independent-layers.md) |

### Containers

`docker/kinesis_gateway_node/Dockerfile` packages a host-built daemon.
`tests/docker/compose.yml` is a working three-node example: nodes
addressed by service name, no static addresses, no privileges. It runs
under Docker and rootless Podman.

### Operating it

- **A node lost.** The others keep taking writes and serving reads while a
  majority of each group is up. A node that comes back catches up from its
  peers, including the segments it missed.
- **Disks.** Below `KINESIS_DISK_FLOOR_BYTES` of free space a node refuses
  writes it would propose or lead, with an error that says why.
- **Clients.** Point clients at all nodes, or at a load balancer over
  them. Any node answers any call.
- **KPL.** KPL calls STS `GetCallerIdentity` before its first write, to
  build the `StreamARN` it sends. Set `StsEndpoint` and `StsPort` to a
  node, as well as `KinesisEndpoint` and `KinesisPort`: every node answers
  `GetCallerIdentity` (signed for `sts`) from the caller's own signature,
  and refuses every other STS action. Left unset, KPL asks
  `sts.<region>.amazonaws.com` even with a custom Kinesis endpoint. KPL
  speaks HTTPS only, so the nodes need TLS; the container scenario puts a
  TLS front before plaintext nodes instead (`tests/kpl/kpl_produce.sh`).
  KCL deaggregates what KPL aggregates, through any node.
- **Moving replicas off a node (evacuate).** Every call below is signed
  with the forwarding secret; `kinesis_gateway_node --admin METHOD OP
  [BODY]` makes one against the node it runs beside, with that node's
  environment. `POST evacuate` with `{"node":"1","targets":[{"id":"4"}]}`
  moves every replica node 1 holds to the targets, one membership change
  per group at a time (the new node is added as a learner, caught up and
  promoted before the old one is removed; a leader hands off first), while
  clients keep writing. The node that takes the call hands the job to
  every other data node, and keeps handing it for ten minutes to any that
  did not answer (a node just restarted on a new address, say), since a
  node without the job never moves the groups it leads. A target the
  cluster's settings do not list
  carries `"raft"` and `"gateway"` addresses, and starts with
  `KINESIS_VOTERS` naming the founding voters so that it joins rather than
  forming groups of its own. `GET evacuate` reports every data node's view
  and `"done"`; `POST evacuate/cancel` stops it. When done, `POST release`
  on the evacuee lets it restart without the `data` role, deleting its
  replicas; a node holding replicas otherwise refuses to start without
  `data` (`KINESIS_DISCARD_REPLICAS=true` deletes them anyway). Moving
  back is the same call the other way, and a released node that is a data
  node again joins as a target.
- **Moving a node's segments (store move).** `POST store-move` with
  `{"to":"volume"}` (optionally `"segment_node"`) moves a data node's
  record segments from its own disk to its volume on a segment node, and
  `{"to":"local"}` brings them back, while the node keeps serving. Sealed
  segments and the active prefix are copied first; the apply loop then
  pauses while the remaining tail (at most `max_fence_bytes`, 4 MiB by
  default) is appended, the copy is checked to match, and the node
  switches; the pause is in `GET store-move`. The new assignment is saved
  on the node and written to the catalog, and wins over `KINESIS_ROLES`
  on the next start. A move whose tail keeps outrunning the copy is
  refused and the old store keeps serving.

## Not supported

`doc/unsupported.md` lists every operation of the pinned model that is not
implemented, with the error it returns (Requirement 2.1). Today that is
`UpdateStreamWarmThroughput` alone. The Channel operations are implemented
and deliver to general purpose S3, not yet to S3 Tables; see
[channels.md](channels.md).
`tools/check_coverage.py`
keeps the list complete. Other differences from AWS are noted on each
subject's page under "Limits and differences" or "Not yet checked against
AWS".
[differential.md](differential.md) describes the test that replays
recordings of real AWS Kinesis against Kythira.
