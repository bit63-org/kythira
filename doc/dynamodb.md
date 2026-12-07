# DynamoDB

Kythira's DynamoDB module (`services/dynamodb/`,
`.kiro/specs/dynamodb-compatible-api/`) speaks the DynamoDB and DynamoDB
Streams APIs (AWS JSON 1.0, API version 2012-08-10). The AWS SDKs, the AWS
CLI, the DynamoDB lock client, KCL 2.x and 3.x with the Streams adapter, and
Terraform's `aws_dynamodb_table` work against it unchanged with
`--endpoint-url`. Tables live in Kythira's Raft groups, which split as they
grow.

This page covers the model, running a cluster, the compatibility switches,
encryption at rest, limits, what is implemented and what is not. The module's layout, file by
file, is in `services/dynamodb/README.md`.

## Model

A cluster is three or five `dynamodb_gateway_node` voters. Each runs a
`multi_raft` host with one RocksDB database for every group it holds, and
serves the API on every node: a request can go to any node, which hands it
to the right group's leader over the forward link.

- **The catalog group** holds table descriptors, their status, table and
  index ids (never reused), and background jobs: deletes, index backfills,
  exports, imports, restores.
- **Item groups** each own a contiguous key range. An item's key is
  `t/<table id>/<h16(partition key)><partition key><sort key>`, where `h16`
  is two bytes of the partition key's SHA-256. Partitions spread evenly
  over the hash space, and one partition's items (an item collection) stay
  together, so a `Query` is one range read on one group and parallel `Scan`
  segments are hash slices.
- **Local secondary index** entries sit inside the item collection, so they
  are written in the item's own Raft entry and are always consistent.
- **Global secondary indexes** have their own key spaces, usually in other
  groups. A write leaves a pending record beside the item, and the
  propagator carries it to the index's group, so index reads
  are eventually consistent, as on AWS.
- **Transactions** (`TransactWriteItems`, `TransactGetItems`) run across
  groups with Kythira's multi-Raft transactions, with AWS's conflict and
  idempotency rules.
- **The change log** records every write in its group. It feeds DynamoDB
  Streams, Kinesis streaming destinations, point-in-time recovery, global
  table replication and vector index graphs. A split closes the parent's
  stream and opens one per child, which DynamoDB Streams shows as shard
  lineage.

A consistent read takes a read barrier on the group leader. An eventually
consistent read may be answered by any replica. Conditions and update
expressions are evaluated when the entry applies, so they see every write
before them.

### Splits

A group splits when it passes 96 MiB or 960,000 keys, at most once an hour
per group by default. The cut is a hash bucket boundary, so it never splits
an item collection. Each split halves a group: one cut per split keeps the
group count growing gradually under load. Merges are off.

Each voter allocates new group ids from its own range (`(ordinal + 1) <<
48` onward, ordinal being its place in the sorted peer list), so two
leaders splitting at once never collide. Each node saves its group layout
(`<data dir>/layout.json`) in the apply path of every split and restarts
from it. Group state survives a restart in RocksDB, so nothing replays the
splits; without the file a restarted node would come back with only its
bootstrap groups.

## Deployment

Build with `CONFIG_DYNAMODB=y` and `CONFIG_ENGINE_ROCKSDB=y`
(`configs/ci_dynamodb_defconfig` has both). Every node takes its settings
from the environment; `dynamodb_gateway_node --help` lists them all.

| Setting | What |
|---|---|
| `KYTHIRA_DYNAMODB_NODE_ID` | this node's id |
| `KYTHIRA_DYNAMODB_PEERS` | `id=http://host:port,...`: every voter's Raft address, this node's included |
| `KYTHIRA_DYNAMODB_RAFT_BIND`, `_RAFT_PORT` | the Raft listener (default port 7000) |
| `KYTHIRA_DYNAMODB_PEER_GATEWAYS` | `id=host:port,...`: every other voter's API address, for forwarded requests |
| `KYTHIRA_DYNAMODB_FORWARD_SECRET` | the HMAC key gateways sign forwarded requests with (16 or more characters, the same on every node) |
| `KYTHIRA_DYNAMODB_ENGINE=rocksdb`, `KYTHIRA_DYNAMODB_DATA_DIR` | where the database, the Raft logs, `layout.json` and `group-ids` live |
| `KYTHIRA_DYNAMODB_TLS_CERT`, `_TLS_KEY` | TLS for the API (port 8000 by default) |
| `KYTHIRA_DYNAMODB_AUTH` | `static` (default), `iam` or `both`: how requests are signed in (below) |
| `KYTHIRA_DYNAMODB_STATIC_KEYS_FILE` | access keys, `id:secret:account:name:role` per line, with `AUTH=static` or `both` |
| `KYTHIRA_DYNAMODB_ACCOUNT_ID` | the account that owns the tables; defaults to the keys' account, and is required when the keys name more than one |
| `KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT` | `read:write` provisioned capacity units one account's tables and GSIs may add up to (`80000:80000`, AWS's default) |
| `KYTHIRA_DYNAMODB_ACCOUNT_LIMITS` | `account=read:write,...`: an account's own limit, as an AWS quota increase would set it |
| `KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT` | `tables:operations`: how many tables an account may have, and how many of them may be creating, updating or deleting at once (`2500:500`, AWS's defaults) |
| `KYTHIRA_DYNAMODB_TABLE_LIMITS` | `account=tables:operations,...`: an account's own table limits |
| `KYTHIRA_DYNAMODB_NAMESPACES` | `on` gives each account its own tables, and the tables made before belong to `KYTHIRA_DYNAMODB_ACCOUNT_ID`; `off` (default). Cannot be turned off once on |
| `KYTHIRA_DYNAMODB_REGION`, `_PARTITION` | the region and ARN partition answers carry (`us-east-1`, `aws`) |
| `KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES` | writes are refused below this much free space (1 GiB) |
| `KYTHIRA_DYNAMODB_SPLIT_BYTES`, `_SPLIT_KEYS`, `_SPLIT_INTERVAL_MS` | the split policy; both thresholds 0 turns splits off |
| `KYTHIRA_DYNAMODB_COMPAT` | the cluster's compatibility profile (below) |
| `KYTHIRA_DYNAMODB_ROLES` | the layers this node runs: unset is all four (`gateway,front_end,data,segments`), as before. `data` makes the node a voter (`PEERS`), with its change log on its own disk under `segments` or in a volume on a segment node (`SEGMENT_NODES`) without it; without `data` the node holds no replica and takes no `PEERS`. `gateway` and `front_end` together serve clients; `gateway` without `front_end` verifies each request (framing, limits, SigV4, `DescribeEndpoints`) and hands it to a front end in `FRONT_END_NODES`, keeping nothing itself when it is alone; `front_end` without `gateway` serves only gateways' handoffs; neither answers clients 404. A front end without `data` needs `DATA_NODES`, `FORWARD_SECRET` and `FRONT_ENDS`. Other sets are refused at start, naming what is missing (`.kiro/specs/dynamodb-independent-layers/`) |
| `KYTHIRA_DYNAMODB_DATA_NODES` | `host:port,...`: data nodes' gateways a front end without the data role asks for routes first; the routes name the rest (each voter's `PEER_GATEWAYS` entry, so list a voter's own gateway there too, or set its `ADVERTISED_ENDPOINT`) |
| `KYTHIRA_DYNAMODB_FRONT_ENDS` | how many front ends share each capacity limit; unset is the number of voters. Set the same count on every node that serves clients |
| `KYTHIRA_DYNAMODB_FRONT_END_NODES` | `host:port,...`: the front ends a gateway without the front_end role hands its verified calls to, in turn; a front end that cannot be reached, or answers that it did not run the call, is skipped for two seconds and the call goes to the next. Needs `FORWARD_SECRET` |
| `KYTHIRA_DYNAMODB_SEGMENT_NODES` | `id=host:port[@group],...`: the segment nodes holding the change log volumes of data nodes without the segments role; `ROLES=segments` alone makes a segment node, listed here under its own id |
| `KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS` | how long a segment node may stay silent before the catalog leader moves its volumes (60000) |
| `KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS` | how long a drain (`POST /_kythira/dynamodb/v1/drain`, signed with the forward secret, or shutdown) lets requests in flight finish; default 10000 |

Which layers to run where, which layer holds which secret, sizing, and
the runbook for moving a running cluster between layouts are in
`services/dynamodb/doc/independent-layers.md`.

Without `PEERS` the daemon runs one node with no Raft on the memory
engine, like DynamoDB Local's `-inMemory`: good for tests, nothing kept.

Backups, exports and imports need a store every node can reach:
`KYTHIRA_DYNAMODB_BACKUP_DIR` (a shared directory) or, in a build with the
AWS SDK, `KYTHIRA_DYNAMODB_BACKUP_S3_BUCKET` (with `_PREFIX`, `_REGION`,
`_ENDPOINT`). Kinesis streaming destinations publish to AWS Kinesis or to
`KYTHIRA_DYNAMODB_KINESIS_ENDPOINT` (a Kythira `kinesis_gateway_node`, for
example). Global tables need `KYTHIRA_DYNAMODB_REPLICA_PEERS` and a
replication principal's keys; `services/dynamodb/README.md` shows the
setup.

`KYTHIRA_DYNAMODB_AUTH` picks who signs requests in. `static` uses the
keys file and its roles. `iam` authenticates and authorizes every request
against Kythira IAM, through a read replica of the IAM group that the
daemon embeds (the `KYTHIRA_IAM_*` settings, as for `redis_gateway_node`);
it takes no keys file and needs `KYTHIRA_DYNAMODB_ACCOUNT_ID`. `both`
sends a request signed with a key from the file to the static roles and
any other to IAM. An access key id both know is an error: the gateway
refuses to start when IAM already has one of its static keys, and refuses
each request signed with such a key if IAM makes one later, so one secret
never stands in for the other. `iam` and `both` need a build with
`CONFIG_DYNAMODB_GATEWAY_IAM` (on whenever `CONFIG_IAM` is); without it
they are refused at start.

`services/dynamodb/tools/chaos/compose.yml` is a working three-node
cluster on RocksDB under Docker or rootless Podman.

## Compatibility profile

By default every behaviour is AWS's. An operator relaxes a behaviour for
the cluster with `KYTHIRA_DYNAMODB_COMPAT=switch=value,...`, or for one
table with the tag `kythira:compat:<switch>`; the table's value wins. No
switch changes an error code, message or status: it only changes whether
the limit or delay applies.

| Switch | AWS value | Relaxed value | Covers |
|---|---|---|---|
| `limits` | `aws` | `relaxed` | item, key, page, batch and transaction sizes |
| `throttling` | `on` | `off` | provisioned capacity enforcement and on-demand throttling |
| `capacity-reporting` | `on` | `off` | `ConsumedCapacity` and `ItemCollectionMetrics` in answers |
| `gsi-consistency` | `async` | `sync` | GSI propagation |
| `count-limits` | `aws` | `relaxed` | table and index counts |
| `ttl-delay` | `aws` | `prompt` | the TTL deletion window |

An unknown switch or value is refused, so a typo in a tag fails at
`TagResource` or `CreateTable` instead of silently keeping AWS's
behaviour.

## Encryption at rest

With a key provider (`KYTHIRA_DYNAMODB_KMS`: `kythira` for Kythira's KMS,
the default in a `kythira_node` that runs the KMS module; `aws`; or
`local`), every table has its own 256-bit table key, stored only wrapped
under a KMS key in the catalog: DynamoDB's owned key when the table names
none, `alias/aws/dynamodb`, or the table's `KMSMasterKeyId`. The setup, the
providers and the table states (`INACCESSIBLE_ENCRYPTION_CREDENTIALS`,
re-sealing a table that gains a key) are in `services/dynamodb/README.md`
("Tables are encrypted at rest"); the KMS's side is `doc/kms.md`.

What is visible on disk in an encrypted table's data directory:

| Where | Visible |
|---|---|
| Engine values (items, LSI and GSI entries) | nothing: sealed with AES-256-GCM under keys derived from the table key, 29 bytes longer than the item |
| Engine keys | partition, sort and index key values, in the clear: the engine orders by them. A table that must hide them needs opaque key values |
| Raft log | each write in the clear, until the log is compacted: values are sealed when a write applies (an `UpdateItem`'s result is known only then) |
| Transaction intents | a transaction's writes in the clear until it settles |
| Backups, point-in-time archives, change records | sealed under the table key |
| Exports | as S3 holds them: in the clear with `S3SseAlgorithm=AES256` (S3's default, which a Kythira bucket directory does not apply), sealed under the KMS key `S3SseKmsKeyId` names with `S3SseAlgorithm=KMS` |
| The catalog | the wrapped table key and the KMS key's ARN; never the table key in the clear |

The KMS's container scenario checks this on Docker and rootless Podman
(`services/hsm/tests/docker/hsm_chaos_test.cpp`,
`encrypted_services_in_kythira_node`): after encrypted writes under a
killed and a partitioned member, no item value appears in any member's
data directory outside the Raft logs, which it reports.

## Limits

AWS's quotas apply as documented: 400 KB items, 2048-byte partition keys
and 1024-byte sort keys, 1 MB `Query` and `Scan` pages, 100 items per
transaction and per `BatchGetItem`, 25 per `BatchWriteItem`, 16 MB batch
answers, 10 GB item collections on tables with LSIs, 20 GSIs and 5 LSIs per
table, and nesting up to 32 levels. Every rule this module checks is listed
with its AWS source page and its test in
`services/dynamodb/doc/invariants.md`; the expectations were also run
against DynamoDB Local 3.3.2. Throttling is on, at a provisioned table's
capacity and at AWS's on-demand defaults, or at an on-demand table's or
GSI's `OnDemandThroughput` maximum when one is set (`ThrottlingException`
with `<Table|Index><Read|Write>MaxOnDemandThroughputExceeded`); each
front end enforces its share (one over `KYTHIRA_DYNAMODB_FRONT_ENDS`,
else over the number of voters). Limits are exact when clients spread
requests over the gateways, and stricter when they do not. A maximum is
kept while a table is provisioned, and applies again when it returns to
on demand. Changing one on a multi-region strongly consistent table is
not supported yet.

## Operations

54 DynamoDB operations and the four DynamoDB Streams operations are
implemented; `services/dynamodb/include/kythira/dynamodb/operations.hpp`
lists them. That covers the control plane, items, `Query` and `Scan`,
batches, transactions, PartiQL, TTL, Streams, Kinesis streaming
destinations, backups, point-in-time recovery, exports and imports, bulk
puts, resource policies, Contributor Insights, vector indexes with
`SearchVectors`, and global tables (version 2019.11.21) with
last-writer-wins replication.

Every request is SigV4-signed and authorized per action and resource, by
IAM's evaluator or the static-key roles. Answers match AWS's wording.
The batch operations are authorized on each table they name,
StartBulkPutItems as `dynamodb:BulkPutItems` on its table and
`dynamodb:StartBulkOperation` on the operation, and a call that succeeds
without any authorization check is refused with a 500. A gateway's tables
belong to one account (`KYTHIRA_DYNAMODB_ACCOUNT_ID`): a caller from
another account is a cross-account caller and needs the table's resource
policy, as on AWS, and a static key from another account reaches nothing.
An ARN naming any other account is not found.

With `KYTHIRA_DYNAMODB_NAMESPACES=on` each account has its own tables
instead: two accounts can each have `orders`, a caller lists and reaches
its own by name, and another account's table only by ARN, as a
cross-account caller (a resource policy with IAM; static keys are
refused). Turning it on moves the tables already there to
`KYTHIRA_DYNAMODB_ACCOUNT_ID`, keeping their names, ARNs and data; this
happens once, on the first request after every node runs with the
setting, and cannot be undone: a gateway started without the setting on
a catalog that has it serves nothing and says why. Every node must run a
version that knows the setting before it is turned on. With a strong
host (`KYTHIRA_DYNAMODB_STRONG_PEERS`) the three regions share the strong
catalog, so all three need the setting and the same
`KYTHIRA_DYNAMODB_ACCOUNT_ID`: the first to settle moves the strong
tables to that account too, and a region that disagrees serves nothing
and says why. A global table is replicated as its owner: a peer finds
the table in the account of the key the replicator signs with, so give
each account with global tables its own replication key in
`KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE` (`account:access_key_id:secret`
per line, a key the peers know in that account); other tables use
`KYTHIRA_DYNAMODB_REPLICA_ACCESS_KEY_ID`. A replica sent with another
account's key fails with a message naming both accounts.

Noisy neighbours are handled as AWS handles them, by quota rather than
at run time: an account's provisioned tables and GSIs may add up to its
limit (`DescribeLimits` reports it), and a CreateTable or UpdateTable
that would pass it gets `LimitExceededException`. On-demand tables do
not count, and per-table throttling still applies to every table. The
check is not transactional, so two concurrent requests can both pass.

Table counts are per account too, as on AWS: an account may have 2500
tables, and 500 of them creating, updating or deleting at once, unless
the operator sets other limits (`KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT`,
`KYTHIRA_DYNAMODB_TABLE_LIMITS`). CreateTable, ImportTable and both
restores check both; UpdateTable and DeleteTable check the second. Past either, the answer is
`LimitExceededException`. These checks are not transactional either.
Expressions were checked against about 3000 cases recorded from DynamoDB
Local, and the operations corpus against recorded scenarios.

## What is not supported

`services/dynamodb/doc/unsupported.md` is the full list. Eight operations
are out of scope and answer `UnknownOperationException`:

- the six global tables version 2017.11.29 (legacy) calls;
- the two replica auto scaling calls, which belong to Application Auto
  Scaling.

Parts of supported operations are also refused or differ, such as
`OnDemandThroughput` changes on a multi-region strongly consistent
table.

## Multi-region strong consistency

A table with `MultiRegionConsistency=STRONG` (task 27) is strongly
consistent across three regions, as on AWS: a write returns once it is
in at least two regions, and a strongly consistent read or a condition
in any region sees every write that returned before it, from any region.

**How.** Each node runs a second multi-raft host, the strong host, beside
its cluster's own. Its groups have the same number of voters in each of
the three regions, so no region holds a quorum alone, and all three
regions apply one Raft log: there is no last-writer-wins step, and
concurrent writes from two regions are ordered rather than conflicting
(`ReplicatedWriteConflictException` is never returned). A strong catalog
group spanning the regions holds what they share: key schema, billing,
GSIs, members and status. Each region's own catalog keeps the per-replica
settings. The design is in `.kiro/specs/dynamodb-compatible-api/design.md`.

**Setup.** Every strong voter gets these on top of its cluster settings;
the three regions must use the same peers list and secret:

| Setting | What |
|---|---|
| `KYTHIRA_DYNAMODB_REGION` | this cluster's region |
| `KYTHIRA_DYNAMODB_STRONG_NODE_ID` | this node's id among the strong voters, unique across the regions |
| `KYTHIRA_DYNAMODB_STRONG_PEERS` | `id=region@http://host:port,...`: every strong voter of the three regions, the same number in each |
| `KYTHIRA_DYNAMODB_STRONG_RAFT_BIND`, `_RAFT_PORT` | the strong Raft listener (default port 7001) |
| `KYTHIRA_DYNAMODB_STRONG_GATEWAYS` | `id=host:port,...`: every other strong voter's API address |
| `KYTHIRA_DYNAMODB_STRONG_SECRET` | the key strong voters sign forwarded requests with (16 or more characters) |
| `KYTHIRA_DYNAMODB_STRONG_HEARTBEAT_MS`, `_ELECTION_MIN_MS`, `_ELECTION_MAX_MS` | wide-area Raft timings (250, 2500, 5000) |

The strong host keeps its state under `<data dir>/strong/`.
`services/dynamodb/tools/strong/compose.yml` is a working three-region
setup under Docker or rootless Podman.

**Using it.** As on AWS:

- Make an existing, empty, ACTIVE table strong with `UpdateTable`:
  `MultiRegionConsistency=STRONG` and `ReplicaUpdates` `Create` for the
  two other regions, or for one of them plus `GlobalTableWitnessUpdates`
  `Create` for the third. A witness region stores the data and votes, but
  has no table to serve.
- Replicas cannot be added later. To leave, delete the two other members
  (both replicas, or a replica and the witness) in one `UpdateTable`.
  Kythira's rule: send it to the region that keeps the table. The table
  becomes that region's own; its groups shrink to that region's voters,
  so nothing is copied.
- `DeleteTable` is refused while the table has replicas.
- GSIs, billing mode and throughput are shared: a change in one region
  reaches the others. Streams, Kinesis destinations, PITR, deletion
  protection and tags are per replica, and every replica's stream holds
  every region's writes.
- Transactions, TTL and LSIs are refused on strong tables.

**Failures.** Lose one region and the other two keep serving everything.
A region that cannot reach either other region keeps answering
eventually consistent reads from its own replica; writes and strongly
consistent reads answer `InternalServerError` after the request
deadline. Like any 500, such a write's outcome is unknown: it can still
commit once the region reconnects. AWS does not document its error for
this case.

**Costs.** A write from a region that does not lead the item's group
crosses regions twice (forward to the leader, then replicate), against
once on AWS, and a strongly consistent read is forwarded to the leader.
Leader placement and follower reads are later improvements. Tables that
are not strong never touch the strong host.

## Testing it

- The module's unit and in-process cluster tests run in CI
  (`dynamodb_*_test`).
- `services/dynamodb/tools/evidence/clients_on_kythira.sh` runs the eight
  conformance clients (the AWS CLI, boto3, aws-sdk-java-v2, the lock
  client, KCL 2.x and 3.x, the Streams adapter and Terraform) against a
  three-node cluster and checks every exchange.
- `services/dynamodb/tools/chaos/run_chaos.sh` SIGKILLs each node of a
  RocksDB cluster in turn while writers fill a table that has a GSI and a
  stream, and groups split. It fails on any lost or duplicated write,
  index entry or stream record.
- `services/dynamodb/tools/strong/run_strong.sh` runs three regions over
  one strong host: cross-region strong reads, racing conditional writes,
  a region SIGKILLed and restarted on its data, and a lone region
  refusing writes.
- `services/dynamodb/tools/migration/run_migration.sh` moves every layer
  (gateway, front end, change log segments, data) off the co-located
  nodes and back under a live workload, SIGKILLing one node of each
  layer on the way, and fails on any lost write, broken condition or
  transaction, duplicated or reordered stream record, or GSI that does
  not converge.
- `KYTHIRA_DYNAMODB_LAYOUT=split clients_on_kythira.sh compose ...` runs
  the conformance clients on the four-service layout: a gateway, a front
  end, three data nodes and three segment nodes.

The `dynamodb-module` workflow runs all of these, under Docker and under
rootless Podman.

### What each layer apart costs

`services/dynamodb/tools/migration/measure_layers.sh` puts the same load
(eight boto3 clients, each putting an item and reading it back strongly
consistent) on the migration cluster in five layouts. One run on a
four-core host, every container on it (2026-11-29):

| Layout | PutItem ops/s | p50 / p90 / p99 ms | GetItem ops/s | p50 / p90 / p99 ms |
|---|---|---|---|---|
| co-located (every role on three nodes) | 116 | 36 / 47 / 59 | 116 | 31 / 43 / 54 |
| gateway apart | 104 | 40 / 54 / 69 | 104 | 35 / 49 / 62 |
| gateway and front end apart | 111 | 36 / 51 / 73 | 111 | 33 / 47 / 69 |
| change logs on segment nodes | 131 | 31 / 44 / 60 | 131 | 28 / 38 / 50 |
| all four apart | 114 | 36 / 48 / 59 | 114 | 32 / 45 / 58 |

On one host the clients and the nine containers share the CPU, so the
load is bound by the host, not by the layout: every layout is within about
ten percent of co-located, and that is within the run-to-run spread. Each
extra hop shows mostly in p99 (about ten milliseconds for a gateway or a
front end apart). It is a check that no layout costs a multiple of
co-located, not a sizing figure: on separate machines each hop adds a
network round trip instead of a context switch.
