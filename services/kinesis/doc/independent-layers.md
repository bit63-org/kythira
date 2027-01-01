# Kinesis independent layers

Task 17 of `.kiro/specs/kinesis-independent-layers/` (Requirements 11.8 and
16). By default every `kinesis_gateway_node` runs every part of the service
in one process. This page explains how to split those parts across nodes,
when splitting is worth doing, how big each layer should be, and how to move
from one layout to another and back without stopping the stream.

## The four layers

| Layer | Role | What it does | State |
|---|---|---|---|
| Gateway | `gateway` | Terminates client connections (HTTPS, HTTP/2 for `SubscribeToShard`), frames requests, verifies SigV4 and STS, mints the request id | None |
| Front end | `front_end` | Runs the Kinesis API on a verified call: resolves the stream, hashes the partition key, authorizes, builds the answer | None (route and catalog caches only) |
| Data | `data` | Holds Raft replicas of the catalog and shard groups, proposes writes, serves reads, runs retention, tiering, channels and on-demand scaling | Raft logs and snapshots |
| Segment store | `segments` | Keeps each data replica's record segments | Record segments |

`KINESIS_ROLES` names the layers a node runs. Leaving it unset means all
four. These are the layouts this build serves:

| `KINESIS_ROLES` | What the node is | Also needs |
|---|---|---|
| `gateway,front_end,data,segments` (default) | Co-located node, as before | nothing new |
| `gateway,front_end,data` | Data node keeping its segments on a segment node's volume | `KINESIS_SEGMENT_NODES` |
| `data,segments` | Data-only voter. It serves its peers, front ends and segment fetches, and answers clients with a 404 naming its roles | |
| `data` | Data-only voter on a volume | `KINESIS_SEGMENT_NODES` |
| `segments` | Segment node | `KINESIS_SEGMENT_NODES`, listing itself |
| `gateway,front_end` | Front end without data. It holds no replica and keeps nothing on disk | `KINESIS_DATA_NODES` |
| `front_end` | Front end that serves only gateways | `KINESIS_DATA_NODES` |
| `gateway` | Gateway that hands every call to a front end | `KINESIS_FRONT_ENDS` |

Any other set is refused at start, and the message names what is missing. A
node that holds Raft replicas on disk refuses to start without `data` until
an evacuation has released it (see the runbook), or until
`KINESIS_DISCARD_REPLICAS=true` tells it to delete them.

The two unusual layouts in that table, `data,segments` and `front_end`
without `gateway`, are reached only by peers: neither answers clients.

## Settings by layer

Every node reads the same Kinesis settings it always did (`KINESIS_LISTEN`,
TLS, keys, `KINESIS_FORWARD_SECRET`, and so on). Splitting adds these:

**Gateway** (`gateway` without `front_end`)
- `KINESIS_FRONT_ENDS`: `host:port,...` of the front ends' listeners. Each
  call goes to a front end chosen by rendezvous hashing: by shard for
  `GetRecords`, `GetShardIterator` and `SubscribeToShard`, and by account
  for the control plane. Those rules give each throttling bucket a single
  owner. Writes and the Lease API go to any front end in turn. The gateway
  retries the next front end only when the call cannot have run there.
- `KINESIS_DRAIN_TIMEOUT_MS` (default 10000): on SIGTERM, or on a signed
  `POST /_kythira/kinesis/v1/drain`, the gateway stops accepting
  connections, ends event streams with `InternalFailureException` (clients
  reconnect elsewhere), and lets calls in flight finish for up to this long.

**Front end without data** (`front_end` without `data`)
- `KINESIS_DATA_NODES`: `host:port,...` of data nodes' internal listeners.
  The front end needs any one of them to answer. It learns routes and
  leaders from them and keeps them in its route cache.
- `KINESIS_FORWARD_SECRET` is required. A data directory is not.
  `KYTHIRA_PEERS` can leave this node out.

**Data node**
- `KINESIS_INTERNAL_LISTEN` (optional): a separate `host:port` for the
  routes between nodes (data-layer API, forwarded writes, segment fetches,
  admin calls), so they can sit on a network that clients cannot reach.
  When it is unset they share `KINESIS_LISTEN`.
- `KINESIS_VOTERS`: the ids that formed the groups. A data node not listed
  there joins as an evacuation target instead of forming groups of its own.
- `KINESIS_SEGMENT_NODES` (see below): set it without `segments` in the
  roles to keep segments on a volume.

**Segment layer**
- `KINESIS_SEGMENT_NODES`: `id=host:port[@placement-group],...`, the same
  on every data node and segment node. Each data replica's volume goes on
  its own segment node, spread across placement groups first and then by
  most free space. A cluster with three voters therefore needs at least
  three segment nodes; list a fourth so a lost one can be replaced.
- `KINESIS_VOLUME_REPLACE_AFTER_MS` (default 60000): how long a segment
  node can stay silent before the catalog leader moves its volumes.

`kythira_node` runs the same module with the same variables. Its
`KYTHIRA_NODE_*` settings fill in `KYTHIRA_PEERS` and `KINESIS_DATA_DIR`.

## Membership and scaling

With `KINESIS_MEMBERSHIP` set on every node, the layers find each other
instead of being listed:

- `KINESIS_MEMBERSHIP`: `id=host:port,...`, the layer membership group's
  voters: one, three or five data nodes, with their internal listeners
  (the API listener when there is none). Each voter holds a replica, on its
  Raft transport, with the last group id of the module's space. The group
  holds no stream data, and its log is in memory: a group that lost its
  state learns every member again from their next round.
- Every node (gateway, front end and data node) announces itself, its
  roles and `KINESIS_ADVERTISE` (default: its host name and its internal,
  else API, port), and reports its load each
  `KINESIS_MEMBERSHIP_INTERVAL_MS` (default 1000): requests per second,
  open event streams, CPU.
- A gateway without a front end routes over the front ends the group lists
  as serving and fresh (reported within three rounds and two seconds). A
  front end without data takes the data nodes the group lists as the seeds
  of its route cache. `KINESIS_FRONT_ENDS` and `KINESIS_DATA_NODES` become
  optional, and are used until the group lists any.
- The members route (`/_kythira/kinesis/members/v1/`) admits a call signed
  with the forwarding secret, or one made under a layer identity of any
  role, so membership needs one of the two.
- `KINESIS_PLACEMENT_GROUP` (default `default`): the placement group a node
  counts in.

**Scaling a stateless layer.** `KINESIS_CAPACITY_LAYER=gateway` or
`front_end` on the voters runs the elastic capacity loop over that layer.
Each voter builds it, and only the group's leader acts, fenced by its Raft
term. It adds a member through the Docker quorum manager when requests
(`_REQUESTS_HIGH`, default 2000 per member per second), streams
(`_STREAMS_HIGH`) or CPU (`_OVERLOAD_CPU`, default 0.85) stay high for
`_SUSTAINED_MS`. It removes one when the layer stays under the low marks
for `_SCALE_IN_SUSTAINED_MS`, never below `_MIN_MEMBERS` (default 2) or
above `_MAX_MEMBERS`. A member is removed only after it drained: the
leader marks it draining in the group, gateways stop choosing it, it
refuses new calls as not executed (so gateways take them elsewhere),
finishes what it has, and marks itself drained. It starts with
`KINESIS_CAPACITY_DRY_RUN=true` (decide and log, provision nothing). The
provider settings are `_DOCKER_URL`, `_DOCKER_IMAGE`, `_DOCKER_NETWORK`,
`_DOCKER_CLUSTER` and `_NODE_PORT`, and `_JOIN_ENV` holds a new member's
settings as `KEY=VALUE;...`. Point `_DOCKER_URL` at
`docker/container_api_proxy/`, not at the daemon's socket. The Docker
quorum manager counts every container labelled `kythira.cluster=<cluster>`
as a member of the layer, so label only that layer's containers.

## Identity between layers

Every internal call is signed with `KINESIS_FORWARD_SECRET`, an HMAC over
its path and body. This covers gateway to front end, front end to data
node, and data node to segment node. The signature carries a timestamp, so
a captured call cannot be replayed later.

The secret alone cannot tell the layers apart: any node that holds it may
make any call. A split cluster therefore gives each node a **layer
identity**:

- **Turning it on.** Set `KINESIS_LAYER_CLUSTER=<name>` on every node.
  Each node's `KINESIS_TLS_CERT` must also carry a SAN URI
  `kythira://kinesis/<name>/<node id>?roles=<role>,...`, with
  `extendedKeyUsage` covering both serverAuth and clientAuth.
  `KINESIS_PEER_CA` names the CA those certificates chain to. Kythira's
  certificate authority issues them with `add_layer_identity`, or you can
  supply your own.
- **What the node does with it:**
  - It refuses to start unless its certificate names this cluster, its own
    node id and every role in `KINESIS_ROLES`.
  - It presents the certificate to every peer it calls, including
    `--admin` calls.
  - It asks its own callers for theirs.
- **Who may call what:**
  - The front-end API takes `gateway`.
  - The data-layer API takes `front_end` or `data`.
  - Segment fetches take `data` or `front_end`.
  - Forwarded writes, transactions, admin calls and the volume API take
    `data`.

  A caller without an identity of this cluster is refused, and so is one
  whose roles the route does not allow (403). This holds even if the caller
  signs with the secret. The routes between data nodes check the signature
  as well. `/healthz`, `/metrics` and the public API need no identity.
- **Over TLS, a split node needs it.** A node whose `KINESIS_ROLES` is
  anything but all four layers refuses to start without
  `KINESIS_LAYER_CLUSTER`. The opt-out is `KINESIS_ALLOW_PLAINTEXT=true`,
  or `KYTHIRA_NODE_INSECURE_PLAINTEXT=1` in `kythira_node`, on a network
  you trust. Without TLS, the secret alone admits a peer, as before.
- **Migrating.** Give the co-located nodes their identities first, before
  any split node joins. That means a rolling restart with
  `KINESIS_LAYER_CLUSTER` and identity certificates. A node with an
  identity refuses calls from a node that has none.
- **Raft RPC.** With `KINESIS_LAYER_CLUSTER`, `kinesis_gateway_node`'s
  Raft listener and client speak mutual TLS with the same certificate, key
  and `KINESIS_PEER_CA`, and `KYTHIRA_PEERS` must name `https://` URLs
  (the plaintext opt-out `KYTHIRA_ALLOW_PLAINTEXT_RAFT` is then not
  needed off loopback). Each Raft request names its sender, and the
  listener takes it only if the caller's identity is that data node, in
  this cluster, with the `data` role; the client talks only to a server
  whose identity is the data node it dialled. So a gateway or front end
  certificate from the same CA is no Raft member, and no data node can
  vote or append as another. The identity stands in for a host name match,
  so compose service names need no DNS SAN. In `kythira_node`, Raft is the
  node's shared listener and its own mutual TLS, which this does not
  change.
- **Replacing a certificate.** Every listener (the API, the internal
  listener, a segment node's, and the daemon's Raft listener and client)
  looks for a new `KINESIS_TLS_CERT` and `KINESIS_TLS_KEY` every
  `KINESIS_TLS_RELOAD_MS` (30 s; 0 reads them only at start) and serves
  the new one from the next handshake, with no restart. Write the pair
  with a rename over the old files. A pair that does not load (a key that
  does not match the chain) keeps the current certificate and is logged.
  Peer clients read the files again at every connection.
- **Revoking an identity.** `KINESIS_LAYER_CRL` names a file of PEM CRLs,
  each signed by a certificate in `KINESIS_PEER_CA`. No listener accepts
  an identity whose serial a CRL lists, from its next request on, and the
  Raft client will not talk to one. The file is read again when it
  changes (checked once a second). A node refuses to start with a CRL it
  cannot read or that the CA did not sign; a later bad file keeps the
  last good list and is logged. Publish a new CRL before its `nextUpdate`
  as you would for any CA: the node does not refuse a stale one.

A gateway passes the caller's verified identity to the front end inside the
call. The front end does not verify SigV4 again: it trusts the gateway.
Treat the secret, and the CA key that issues `gateway` identities, as you
would the cluster's root key.

## Sizing

- **Gateways** scale with connections and TLS work: the number of open
  `SubscribeToShard` streams, plus request rate times request size. They
  hold no state, so add gateways behind the load balancer until each one's
  CPU stays well under half. Two is the minimum for availability.
- **Front ends** scale with request rate. A shard's reads always go to the
  same front end (affinity), where its read buckets live, so size for the
  busiest shards' read rate as well as the total. They
  hold no state; two is the minimum.
- **Data nodes** scale with shards and write bytes, exactly as co-located
  nodes do today. Three (or five) voters per group. They do the Raft work
  and, without `segments`, also make a network round trip per barrier.
- **Segment nodes** scale with retained bytes and with barrier rate. Give
  each one the disk a co-located node would have needed for its segments.
  Keep one more segment node than there are voters, so a lost one can be
  replaced at once.

The split adds about 2 ms to a call at p50 and p99 on one shared-disk
sandbox, and held at least as many hot shards per group as co-located
nodes there: see "co-located against the four-way split" in
[throughput.md](throughput.md).

Each data node reports its segment layer's free space to the same disk floor
(`KINESIS_DISK_FLOOR_BYTES`) and capacity probe it uses for a local disk.

## Trade-offs

Splitting costs latency:

- **One extra hop per call** for each boundary crossed: gateway to front
  end, then front end to data node. A front end co-located with data serves
  reads from a local replica without that second hop.
- **A network round trip per barrier** when segments are on a volume: a
  write is acknowledged only after the segment node has made it durable.
  That adds the round trip to every write and to every replica's apply.
- **More moving parts.** A lost segment node stops the data replicas whose
  volumes it held until their volumes are replaced. A lost front end moves
  its affinity share to the next one.

It buys independent scaling (connection-heavy fan-out on gateways without
adding Raft voters), placement (segment disks on storage hosts, Raft on
fast-CPU hosts), and blast radius (a gateway crash drops connections, not
replicas). A small cluster, or one whose load grows evenly, is better off
co-located. Co-located stays the default, and no layout requires a split.

## Failure behaviour

- **Gateway lost:** its in-flight calls and event streams fail; clients
  retry on another gateway.
- **Front end lost:** gateways send its share to the next front end in
  rendezvous order.
- **Data node lost:** the same as today. Groups elect a new leader and
  front ends refresh their routes.
- **Segment node lost:**
  1. Each data replica whose volume it held stops applying (a skipped
     entry would diverge) and reports itself unhealthy on `/healthz`.
  2. Within a second it hands the leadership of every group it leads to
     another voter, so the groups keep serving on the rest of their quorum.
  3. After `KINESIS_VOLUME_REPLACE_AFTER_MS`, the catalog leader moves each
     of those volumes to a segment node that answers, at the next epoch.
  4. The data node saves the new assignment and asks to be restarted (on
     `/healthz` and in its log).
  5. On restart it opens the new volume and restores into it from a
     snapshot and its peers.

  A segment node that comes back inside the window resumes as it was.
- **A partition between layers** shows up as `InternalFailure` (which every
  Kinesis client retries), never as an answer served from cache.

## Observing a split cluster

- Each node reports its roles in `/healthz`, in the `x-kythira-roles` header
  and in `kythira_kinesis_role{role=...}`.
- Gateways report how their handoff to front ends is going
  (`kythira_kinesis_gateway_front_end_calls`, `_failovers`, `_unplaced`,
  `_unanswered`). Front ends without data report their data-layer calls
  (`data_api_calls`, `_not_leader`, `_stale_route`, `_unreachable`). Data
  nodes count the data-layer calls they served by kind and status
  (`kythira_kinesis_data_api_served_total`).
- The client's request id (`x-amzn-RequestId`) travels with every
  data-layer call in `x-kythira-request-id`. A failed call is logged on the
  front end and on the data node with `[request <id>]`.
- `KINESIS_OTLP_ENDPOINT` (an OTLP/HTTP collector's base URL, such as
  `http://otel-collector:4318`; `KINESIS_OTLP_HEADERS=k=v,...` for a key)
  turns on traces. Every layer records a span per call and sends it to
  `/v1/traces` as OTLP/JSON, with `service.name=kythira-kinesis`,
  `service.instance.id` the node id and `kythira.roles` its roles. Calls
  between layers carry a W3C `traceparent`, so one client call is one
  trace: the gateway's server span (`Kinesis.PutRecord`, a child of the
  client's own span when it sent a `traceparent`), the front end's
  `kinesis.front_end_api` and `Kinesis.PutRecord execute`, and each data
  node's `kinesis.data_api <kind>` (`propose`, `catalog`, `read`, ...).
  Spans carry `kythira.layer`, `aws.request_id` and the answer's status;
  a 5xx marks the span as an error. Spans leave from the exporter's own
  thread in batches, and a collector that is down costs dropped spans,
  never a slower call. Without the setting nothing is recorded. It needs a
  build with cpp-httplib.
- A gateway counts the calls each front end answered
  (`kythira_kinesis_gateway_front_end_answered_total{front_end=...}`), so a
  front end that affinity overloads or one that stopped taking calls
  shows. A data node times its segment durability barriers
  (`kythira_kinesis_segment_barrier_seconds` count and sum, and
  `_max_seconds`): with its segments on a segment node each barrier is a
  call there, so this is the data layer's wait on the segment layer.
- Admin calls are signed with the forwarding secret (and, with
  `KINESIS_LAYER_CLUSTER`, carry the node's identity). `kinesis_gateway_node
  --admin METHOD OP` makes one call to the local node, or to
  `KINESIS_ADMIN_TARGET`.
  - `GET node` shows this data node's roles, groups held and led, segments
    and health.
  - `GET cluster` shows every data node, each segment node with its free
    space, the volume assignments and, with the membership group, every
    member of every layer with its drain state and load.
  - `GET volume` shows this node's volume and the catalog's records.

## Migration runbook

Every intermediate state is a supported layout, so a migration is a
sequence of ordinary operations, each of which can be undone. The
`kinesis_migration_test` and container suites run each path both ways
under load. Run each admin call on any data node (`kinesis_gateway_node
--admin ...`), and wait for one step to finish before starting the next.

### Co-located to the four-way split

Start with nodes A, B and C, each running every role.

1. **Gateways and front ends.** Start front ends with
   `KINESIS_ROLES=gateway,front_end` and `KINESIS_DATA_NODES` pointing at
   A, B and C. Then start gateways with `KINESIS_ROLES=gateway` and
   `KINESIS_FRONT_ENDS` naming the front ends (A, B and C can be listed
   too). Move client DNS or the load balancer to the gateways. Undo by
   moving clients back and stopping them; nothing else changed.
2. **Segment nodes.** Start segment nodes (`KINESIS_ROLES=segments`) and
   set the same `KINESIS_SEGMENT_NODES` on every node. A data node that
   keeps `segments` in its roles still uses its own disk, so this step
   changes nothing yet.
3. **Data-only nodes.** Start each new data node (D) with
   `KINESIS_ROLES=data` (segments on a volume) or `data,segments` (own
   disk), with `KINESIS_VOTERS` naming the founding ids so that it joins
   instead of forming groups. Then move A's replicas to it:

   ```
   kinesis_gateway_node --admin POST evacuate \
     '{"node":"<A>","targets":[{"id":"<D>","raft":"http://<D>:7100","gateway":"<D>:4567"}]}'
   kinesis_gateway_node --admin GET evacuate     # until "done": true
   ```

   Each group's leader adds D as a learner, promotes it, hands off
   leadership if A had it, and removes A. Then release A:

   ```
   KINESIS_ADMIN_TARGET=<A>:4567 kinesis_gateway_node --admin POST release
   ```

   Repeat for B and C. `POST evacuate/cancel` stops a job between changes.
4. **Retire or repurpose A, B and C.** Restart them as
   `gateway,front_end` with `KINESIS_DATA_NODES`, or stop them.

### Moving segments without replacing a replica

A data node can move its own segments between its disk and a volume in
place, which is useful for a cluster that cannot add a node:

```
kinesis_gateway_node --admin POST store-move '{"to":"volume"}'   # or {"to":"local"}
kinesis_gateway_node --admin GET store-move                      # until "state" is "done"
```

The node copies sealed segments, then the active prefix, then fences apply
briefly (tens of milliseconds in the loopback runs) to copy the tail and
switch. It saves the new assignment and writes it to the catalog. A move
that cannot reach the target is refused and changes nothing. The runbook
above prefers replacing replicas, because that path is the one a failed
node already takes.

### Back to co-located

Run the same steps in reverse:

1. Restart one of the original nodes with every role and no
   `KINESIS_DATA_NODES`. A released node that starts with `data` joins as an
   evacuation target.
2. Evacuate each data-only node to it (`{"node":"<D>","targets":[{"id":"<A>"}]}`),
   then release D and stop it.
3. Move any volume back with `store-move {"to":"local"}`, or let the
   evacuation target keep its own disk.
4. Move clients back to the co-located nodes, then stop the gateways, front
   ends and segment nodes.

### Checks after each step

- `GET evacuate` reports `done` on every data node, and `GET cluster` lists
  every data node as healthy.
- Producers and consumers see no errors beyond retried `InternalFailure`
  during leader changes.
- `kythira_kinesis_gateway_front_end_unanswered` and the front ends'
  `data_api_unreachable` counters stop rising.
