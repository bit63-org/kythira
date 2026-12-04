# Independent layers

`.kiro/specs/dynamodb-independent-layers/` Requirement 13.1. This page covers:

- the four layers `dynamodb_gateway_node` is made of;
- how to choose which run on which node;
- which layer holds which secret;
- what to size each layer by;
- how to move a running cluster between layouts in both directions.

The settings are in `doc/dynamodb.md` ("Deployment") and
`dynamodb_gateway_node --help`.

## The layers

```
 clients ──HTTPS, SigV4──▶ gateway ──handoff──▶ front end ──ops──▶ data ──volume API──▶ segments
```

| Layer | Does | Keeps | A node lost costs | Grows with |
|---|---|---|---|---|
| gateway | framing, request limits, SigV4, `DescribeEndpoints`, health, drain | nothing | nothing: clients retry on the next gateway | request rate, signature checks, open connections |
| front end | authorization, expressions and PartiQL, every handler, capacity throttling | its share of each table's capacity buckets | nothing: its share moves to the others within a refresh | request rate, expression work, `Scan` and `Query` pages |
| data | the Raft groups (items, catalog, indexes), table keys, transactions, every background worker (GSI propagation, TTL, Kinesis destinations, global tables, PITR, backups, the strong host) | a replica of each group it is in, on RocksDB | nothing while each group keeps a majority | data stored, write rate, number of groups |
| segments | the change log (Streams, PITR, the Kinesis publisher's cursors), one volume per data replica | the volumes it holds | volumes move to another segment node after `VOLUME_REPLACE_AFTER_MS` (60 s) | stream write rate, stream retention |

Gateways and front ends keep nothing on disk. Add or remove them at will:

- put gateways behind a load balancer;
- list front ends in each gateway's `FRONT_END_NODES`;
- stop either kind with a drain, which lets requests in flight finish.

Data nodes and segment nodes hold state, so they only change through the
migration calls below.

## Roles and layouts

`KYTHIRA_DYNAMODB_ROLES` picks a node's layers. Unset means all four, which
is the layout every cluster starts in. Each layer can then move onto nodes
of its own, one at a time, and come back. No layout is required, and every
move has a path back.

| Layout | Nodes (roles) | Clients connect to |
|---|---|---|
| co-located | 3 or 5 voters, every role | any voter |
| gateway apart | voters `front_end,data,segments`; gateways `gateway` (`FRONT_END_NODES` = the voters) | the gateways |
| front end apart | voters `data,segments`; front ends `front_end` (`DATA_NODES`, `FRONT_ENDS`), with or without `gateway` | gateways or front ends |
| change logs apart | voters `data` (`SEGMENT_NODES`) plus whichever of `gateway` and `front_end` they keep; segment nodes `segments` | as before |
| all four apart | gateways, front ends, voters `data`, segment nodes | the gateways |

What each kind of node needs, beyond the common settings (keys,
`FORWARD_SECRET`, TLS):

- **Gateway alone** (`gateway`): `FRONT_END_NODES`. It needs no `PEERS`,
  data directory or engine.
- **Front end without data** (`front_end`, or `gateway,front_end`):
  - `DATA_NODES`: the data nodes' gateways to ask for routes;
  - `FRONT_ENDS`: how many front ends share each capacity limit, set the
    same on every node that serves clients;
  - empty `PEERS` and `VOTERS`;
  - a non-RocksDB engine, since it keeps nothing. Otherwise the node
    refuses to start.
- **Data node without segments** (`data`, perhaps with `gateway` and
  `front_end`): `SEGMENT_NODES`, `id=host:port[@group],...`, listing every
  segment node. At start it waits up to 60 s for its volume.
- **Segment node** (`segments`): its own id in `SEGMENT_NODES`, a
  `DATA_DIR`, the keys and the forward secret.

`services/dynamodb/tools/migration/compose.yml` has every kind of node
wired by service name, under both Docker and rootless Podman. The evidence
compose file's `split` profile (`tools/evidence/compose.yml`) has the
four-way split.

## Which layer holds which secret

| Secret | Where | Used for |
|---|---|---|
| Access keys (`STATIC_KEYS_FILE`) or the IAM replica (`AUTH=iam`) | gateways check SigV4 with them; front ends authorize the identity the gateway hands over | client sign-in and policies |
| `FORWARD_SECRET` | every node | the gateway-to-front-end handoff, front end-to-data ops, volume calls, the admin and drain calls |
| Table keys, and the KMS credentials or key provider (`KYTHIRA_DYNAMODB_KMS`, `AWS_*` for `aws`) | data nodes only | item values are sealed in the state machine, so conditions and updates run on plaintext in `apply()` on the data node |
| Kinesis destination credentials (`AWS_*`, `KINESIS_ENDPOINT`) | data nodes (the publisher runs on the group leader) | streaming destinations |
| Backup and export store credentials (`BACKUP_S3_*`) | data nodes | backups, PITR, exports, imports |
| Global table peers' keys, `STRONG_SECRET` | data nodes | replication between regions, the strong host |
| None | segment nodes | change log records are sealed before they are appended, so a volume holds ciphertext |

A front end never sees item plaintext at rest and never calls the KMS
for items. Splitting the front end off therefore keeps every key and
cloud credential off the nodes that parse client requests.

Today every node refuses to start without access keys (or `AUTH=iam`)
whatever its roles, because the settings are read before the roles. So
the keys file has to be on segment nodes and data-only nodes too, even
though only gateways check signatures with its secrets. Letting those
roles start without it is a follow-up.

## Sizing

- **Gateways.** Size by connections and signature checks. Each API
  connection holds a thread (`MAX_CONNECTIONS`, 256 by default). Two
  gateways is the minimum for availability. Add more when CPU on the
  existing ones is spent on TLS and SigV4.
- **Front ends.** Size by request rate and expression work; a `Scan` or a
  filtered `Query` page costs the front end more than the data node.
  - Capacity limits are shared: each front end enforces
    `1 / FRONT_ENDS` of every table's and account's limit. Change
    `FRONT_ENDS` on all of them when you add or remove one.
  - A table is never pinned to one front end, so a hot table spreads over
    all of them.
- **Data nodes.** Run 3 voters (one failure tolerated) or 5 (two). Groups
  split at `SPLIT_BYTES` (96 MiB) or `SPLIT_KEYS` (960,000 keys), and each
  voter leads some of them, so write capacity grows with groups, not with
  voters.
  - Disk is the items plus their index entries, the Raft logs since the
    last snapshot, and the same again for compaction.
  - The background workers all run here, so leave headroom for GSI
    backfills and TTL sweeps.
- **Segment nodes.** Size disk by stream write rate times retention
  (Streams keep 24 hours) for every replica they hold. Three, in separate
  failure domains, let a volume move when one is lost.

### What each layer apart costs

`tools/migration/measure_layers.sh` puts the same load on each layout.
Its numbers are in `doc/dynamodb.md` ("What each layer apart costs").

On one host every layout was within about ten percent of co-located,
with each extra hop showing mostly in p99. On separate machines, each hop
apart adds one network round trip to every call. Split a layer when it is
the one running out (CPU on gateways or front ends, disk or write rate on
data nodes, stream volume on segment nodes), or when keys must stay off
the nodes that face clients. Don't split by default.

## Migration runbook

Every step works under live traffic. The container scenario
(`tools/migration/run_migration.sh`) walks the whole path out and back
with a workload running, and SIGKILLs one node of each layer on the way.
The in-process paths are in `dynamodb_migration_paths_test`.

### Admin calls

Data nodes serve the migration calls as
`POST /_kythira/dynamodb/v1/admin/<op>` on the API port. Each call is
signed with the forward secret:

- `X-Kythira-Forward-Time` is the time in milliseconds;
- `X-Kythira-Forward-Mac` is HMAC-SHA256 over `time\npath\n` followed by
  the body, in hex.

`tools/migration/migration_driver.py` makes them:

```sh
export FORWARD_SECRET=... ADMIN_SCHEME=https SSL_CERT_FILE=ca.pem
python3 migration_driver.py admin   ddb-2:8000 evacuate/status '{}'
python3 migration_driver.py evacuate ddb-2:8000 '<body>'    # starts it and waits until done
python3 migration_driver.py store-move ddb-2:8000 '<body>'  # starts it and waits until done
```

| Op | Body | Does |
|---|---|---|
| `evacuate` | `{"node":"1","targets":[{"id":"4","raft":"http://ddb-4:7000","gateway":"ddb-4:8000"}]}` | moves every replica node 1 holds to the targets; a target outside `VOTERS` joins. It is fanned out to every data node, so send it to any one |
| `evacuate/status` | `{}`, or `{"scope":"node"}` for one node's view | the job merged across the data nodes; `"done":true` when finished |
| `evacuate/cancel` | `{}` | stops the job; replicas already moved stay moved |
| `release` | `{}` | sent to the evacuee itself once its job is done; it may then restart without `data` |
| `store-move` | `{"to":"volume","segment_node":"22"}` or `{"to":"local"}` | moves this node's change log in place, onto a segment node's volume or back to its own disk |
| `store-move/status` | `{}` | `"state"` is `running`, `done` or `refused` |

### Gateway apart, and back

1. Start gateways with `ROLES=gateway` and `FRONT_END_NODES` listing the
   voters' API addresses.
2. Point clients (or the load balancer) at the gateways.
3. To stop them serving clients, set the voters to
   `front_end,data,segments` and restart them one at a time. A voter
   without `gateway` serves only handoffs.

Back: give the voters `gateway` again and restart them one at a time.
Then point clients at the voters and stop the gateways, which drain
first.

### Front end apart, and back

1. Start front ends with `ROLES=front_end` (or `gateway,front_end` to
   serve clients directly), `DATA_NODES`, `FRONT_ENDS`, empty `PEERS` and
   `VOTERS`, and the memory engine.
2. Change each gateway's `FRONT_END_NODES` to the new front ends and
   restart the gateways one at a time. The scenario first gives the
   gateways both the old and the new front ends, so a gateway always has
   one up.
3. Restart the voters as `data,segments` (plus `gateway` if clients
   still reach them).
4. Set `FRONT_ENDS` to the new count everywhere.

Back: list the voters in `FRONT_END_NODES` again, give them `front_end`,
and stop the front ends.

### Change logs apart, and back

1. Start segment nodes (`ROLES=segments`, ids in `SEGMENT_NODES`).
2. Give every data node the same `SEGMENT_NODES`.
3. On each data node in turn, run
   `store-move '{"to":"volume","segment_node":"<id>"}'` and wait until it
   is `done`.
4. Restart each one with `ROLES` without `segments`. It finds its volume
   from the catalog (`dynamodb-volume.json`).

A segment node lost for longer than `VOLUME_REPLACE_AFTER_MS` has its
volumes moved by the catalog leader. A replica on a new volume fetches its
open stream from a peer.

Back: give the data nodes `segments` again and run
`store-move '{"to":"local"}'` on each.

### Data nodes apart (replacing or removing a voter), and back

1. Start the new data node with `ROLES=data`, `PEERS` listing every voter
   and itself, and its id left out of `VOTERS`.
2. Send `evacuate` to any data node, naming the node to empty and the new
   node as the target. Wait for `evacuate/status` to say done.
3. Send `release` to the evacuee. Retry for up to a minute: its own view
   of the job can lag the node the job ran on.
4. Restart the evacuee without `data`, for example as a front end (empty
   `PEERS` and `VOTERS`, memory engine), or stop it. It refuses to start
   without `data` while it holds replicas, unless it was released or
   `DISCARD_REPLICAS=1` says to delete them.

Back: restart the node with `data`. Having left its groups, it joins
instead of founding them again empty. Then evacuate the other node onto
it, release that node and stop it. Split id ranges are never reused, so
group ids stay unique across any number of these moves.

### When something fails part way

- **A node is killed during a step.** The rest of its layer carries on:
  the scenario requires writes to keep being acknowledged while each kind
  of node is down. Start the node again on the same data directory.
- **An evacuation stalls.** In `evacuate/status`, each data node's view
  lists the evacuee's groups it still sees and the step it is taking on
  the ones it leads, and an unreachable node shows as such. `evacuate/cancel` stops it with the moved replicas kept, and
  `evacuate` can be sent again.
- **A store move is `refused`.** The status says why, for example a
  segment node not in `SEGMENT_NODES`. The change log stays where it was.

## Tests

- `dynamodb_migration_paths_test`: each path in both directions, in
  process.
- `tools/migration/run_migration.sh`: the whole path in containers with a
  node of each layer killed, on Docker and rootless Podman.
- `KYTHIRA_DYNAMODB_LAYOUT=split tools/evidence/clients_on_kythira.sh`:
  the conformance clients, and the operations corpus replay, on the
  four-way split.
- `tools/evidence/layers_on_aws.sh`: the split layout against real AWS.
  Dispatch only; each run needs Clark's go.
