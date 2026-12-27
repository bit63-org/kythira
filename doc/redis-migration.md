# Migrating between Redis and Kythira

This guide is for an operator moving a dataset from Redis, Valkey,
ElastiCache or MemoryDB into a Kythira cluster, or back out again. It
says which path to use, how to run it as a cut-over with a way back, and
where Kythira behaves differently from a Redis server. The commands
themselves are specified in [redis-gateway.md](redis-gateway.md)
(*Serialization and key migration* and the sections after it); this guide
links there rather than repeating every option. The design is
`.kiro/specs/redis-migration-tooling/`.

## The paths

Three kinds of path, each in both directions:

| Kind | Into Kythira | Out of Kythira | Writes during it | Works with ElastiCache / MemoryDB |
|---|---|---|---|---|
| RDB file | `KYTHIRA.RDB IMPORT` (or the tool's `import`) | `KYTHIRA.RDB EXPORT` (or the tool's `export`) | stopped (or lost after the file) | yes, through S3 backups and restores |
| Replication | `REPLICAOF host port` on Kythira | `REPLICAOF <kythira> port` on the Redis server | continue, streamed | no: both refuse `SYNC`/`PSYNC` |
| Bulk copy | `KYTHIRA.MIGRATE FROM` (or the tool's `copy`) | `KYTHIRA.MIGRATE TO` (or the tool's `copy`) | continue, caught up by a final pass | yes |

And one check for all of them: `KYTHIRA.MIGRATE VERIFY` (or the tool's
`verify`) compares two sides key by key.

**Which to pick.**

- A self-managed Redis or Valkey you can point a replica at: **replication**.
  It is the only path that follows every write until the moment you cut
  over, so the outage is the time to stop writes and repoint clients.
- ElastiCache or MemoryDB: **bulk copy** while the application runs, then a
  short write stop for the final pass and a verify. Use the **RDB file**
  path when an outage the length of a backup and import is acceptable, or
  to seed a new cache before Kythira exists.
- A self-managed Redis or Valkey **Cluster** of a pinned version: join it
  as a member and move slots (see *Cluster membership*); clients keep
  running against the same seeds.
- Out of Kythira to a self-managed server: replication again (the server
  becomes Kythira's replica). Out to ElastiCache or MemoryDB: bulk copy,
  or an export restored through S3.

**Inside the cluster or outside it.** The gateway commands run as
migration **jobs** inside the cluster: they checkpoint, survive a front end
restart (with the catalog), move to another front end or to a
`KYTHIRA_REDIS_ROLES=migration` node, and are controlled with
`KYTHIRA.MIGRATE STATUS|PAUSE|RESUME|CANCEL <job>` (see *Migration jobs*).
The stand-alone tool `kythira-redis-migrate` runs the copy and file paths
from any machine that can reach both sides, speaking only RESP, and
resumes from a `CHECKPOINT` file. Use the tool when Kythira is not one of
the sides (Redis to ElastiCache, a backup into a new cache), when the
gateways cannot reach the source, or to keep the copy's load off the
cluster.

## What travels, and what does not

Every path carries, per key, its type, value, deadline to the millisecond
and database, and function libraries where both sides have them. A key
that cannot be carried is **named and counted, never dropped silently**,
and the job goes on unless it is `STRICT`:

| Not carried into Kythira | Why | What to do |
|---|---|---|
| Sorted sets, streams, module types, hashes with field expirations | Kythira does not hold them yet | Find them first with `KYTHIRA.RDB IMPORT ... DRYRUN` (counts per type) or the source's `--bigkeys`/`SCAN TYPE`; keep those keys on Redis or change the application |
| Keys in a database other than 0 | Kythira has one database | Import one database (`DB n`) per Kythira cluster or key prefix (`PREFIX "" db3:`) |
| Values over the cluster's limits | Kythira's size limits | Raise the limits or leave the keys |
| Keys outside the operator's ACL scope, or refused by the immutable-value rule | The job writes as the operator | Run as an admin user with every key in scope; set the prefixes mutable |
| Function libraries in a build without scripts (`CONFIG_REDIS_GATEWAY_SCRIPTING`), or before format level 4 | Kythira cannot hold them there; each one is a refusal named `(function library) <name>` | Build with scripts and run `KYTHIRA.FORMAT UPGRADE 4` (5 for functions that write) before the migration |
| Function libraries changed on Kythira after a Redis replica synced | Libraries live in the catalog, not in a group's change feed, so the stream does not carry them | Load the change on the replica's next full sync, or run the same `FUNCTION LOAD` there after cut-over |

Out of Kythira, every type Kythira holds is accepted by Redis 7.0 and
later and by every Valkey. Pick the RDB version the target reads (below).

## Before any migration

1. **Size it.** On the source: `INFO memory` (`used_memory_dataset`),
   `INFO keyspace` (keys per database, how many have deadlines), and for
   a file `KYTHIRA.RDB IMPORT <file> DRYRUN`, which reads the whole file,
   checks its checksum, and reports counts per database and type and
   every key that would be refused. Give the Kythira cluster room for the
   dataset plus its replicas.
2. **Check the types.** Anything in the table above needs a decision
   before the copy, not after the cut-over.
3. **Credentials.** Create a user on the other side for the migration,
   and pass its password by reference (`PASSWORD-FILE` in
   `KYTHIRA_REDIS_MIGRATION_DIR`, `PASSWORD-ENV KYTHIRA_MIGRATE_*`, or
   `SECRET <name>`, below) or use IAM (`IAM
   elasticache|elasticache-serverless|memorydb <region> <name>`) so that
   any worker can resume the job. Use `rediss://` or `TLS` to
   anything outside a trusted network. The source user needs `SCAN`,
   `DUMP`, `PTTL`, `TYPE` (and `FUNCTION`); a target user needs `RESTORE`
   (`@dangerous`) or, without it, `SET`/`HSET`/`SADD`/`RPUSH`/`RENAME`.
   `SECRET` keeps the password in the cluster's catalog, sealed under
   its KMS provider, so no file or variable has to be on every gateway:
   `KYTHIRA.MIGRATE SECRET SET <name> <password>` seals it (the value is
   never stored plain, logged, audited or shown in `SLOWLOG`), and jobs
   name it as `USER <user> SECRET <name>`; every worker that runs or
   resumes the job opens it again. `SECRET LIST` shows each name, the
   KMS key that wraps it and when it was sealed; `SECRET DEL <name>`
   removes it (a job that needs it then fails saying so); `SECRET
   ROTATE` re-seals every secret under the configured key, after a new
   key id or a KMS key rotation. The gateways read the provider from
   `KYTHIRA_REDIS_MIGRATION_KMS` (`local`, `aws` or `kythira`, with
   `_KMS_KEY_ID`, `_PASSPHRASE`, `_KMS_ENDPOINT`, `_KMS_REGION`,
   `_KMS_CA`, named as the Raft log's `KYTHIRA_RAFT_LOG_KMS*` settings),
   or, unset, the Raft log's own settings; with neither, `SECRET` is
   refused. Every gateway needs the same provider (for `local`, the same
   passphrase). The stand-alone tool cannot open secrets: give it
   `PASSWORD-FILE` or `PASSWORD-ENV`.
4. **ACL on Kythira.** Recreate the application's users on Kythira
   (`ACL SETUSER` with `KYTHIRA_REDIS_ACL_MODE=catalog`, or the ACL file)
   before the cut-over; Kythira's ACL differs from Redis's (see *The
   replicated ACL*).
5. **Raise the format level** the data needs: `KYTHIRA.FORMAT UPGRADE 3`
   for hashes, sets and lists, `4` for the catalog (jobs that survive a
   front end), `5` for functions, `6` so inbound replication applies each
   command once even when a retry hides an earlier commit (stream fences).
6. **Decide how writes stop** at cut-over, on both sides (*Stopping
   writes*, below), and rehearse it.

## Stopping writes

Every runbook ends with a short window in which neither side takes
writes, so that the final pass and the verify see a still dataset.

- **Redis and Valkey:** `CLIENT PAUSE <ms> WRITE` pauses every client's
  writes (reads go on) for the given time; `CLIENT UNPAUSE` ends it. A
  replica that Kythira streams to is unaffected.
- **ElastiCache and MemoryDB:** `CLIENT PAUSE` is available; it applies to
  the node it is sent to, so send it to every primary of a cluster-mode
  cache.
- **Kythira:** `CLIENT PAUSE <ms> [WRITE|ALL]` and `CLIENT UNPAUSE` act
  on the whole cluster, not one gateway: the pause is a catalog record
  (deadline and mode) that every gateway applies before the command
  answers `OK`, so clients are held whichever gateway they use. Held
  commands wait unanswered, as in Redis, and run when the pause ends;
  `WRITE` holds writes, `EVAL`/`EVALSHA`/`FCALL`, `PUBLISH`, `PFCOUNT`,
  `WAIT` and an `EXEC` whose queue writes, and lets reads, `PING` and
  replication (`SYNC`/`PSYNC`/`REPLCONF`) through. `UNPAUSE` on any
  gateway lifts it within about 50 ms. The deadline is wall-clock time
  in the record, so the pause ends on time even if the gateway that set
  it dies (keep the gateways' clocks in sync: a gateway whose clock is
  ahead releases early). Migration jobs and gateway-to-gateway traffic
  are never held. A pause needs the catalog (format level 4); `CLIENT
  PAUSE` needs `@admin` (`ops`-style users). A cluster that is a replica
  (`REPLICAOF` active) already refuses client writes.

## Runbooks

Each runbook is: prepare, copy or sync, catch up, verify, stop writes,
final check, repoint clients, resume. Each ends with its **rollback**: the
path back if the application must return after the cut-over. Keep the
old side, untouched and not written to, until the rollback window has
passed: **at least one full business cycle (a week is a sensible
default), and never less than the time it takes to notice a wrong
answer.** Before deleting it, take a final backup of it.

### Into Kythira by replication (self-managed Redis or Valkey)

1. Prepare as above. Empty the cluster (`FLUSHALL`) if it holds anything:
   keys the snapshot does not hold are left as they were.
2. On one front end: `REPLICAOF <host> <port> USER <user> PASSWORD-ENV
   KYTHIRA_MIGRATE_SRC [TLS]`. It runs as a `replicate-in` job; watch it
   with `INFO replication` (`master_link_status:up`,
   `master_last_io_seconds_ago`, the offset) or `KYTHIRA.MIGRATE STATUS`.
   Point no clients at the cluster yet: while replicating, that front end
   refuses writes, and other front ends do not (*Replicating from a Redis
   primary*).
3. Wait for the full sync, then for the offset to follow the primary's
   (`INFO replication` on both: Kythira's offset close to the primary's
   `master_repl_offset`). The primary's `WAIT 1 0` returns once Kythira
   acknowledged.
4. Verify while it runs: `KYTHIRA.MIGRATE VERIFY <host>:<port> ... SAMPLE
   10000` reports differences that are only lag; a clean sample is the
   signal to schedule the cut-over. Check `commands-failed` and the job's
   refusals for commands Kythira could not apply.
5. Cut-over: `CLIENT PAUSE <ms> WRITE` on the primary; wait until
   Kythira's offset equals the primary's; `KYTHIRA.MIGRATE VERIFY ...
   FULL` (with a `MATCH` per key family for large datasets); `REPLICAOF
   NO ONE` on Kythira; repoint the clients; leave the primary paused or
   make its users read-only.
6. Resume: the clients now write to Kythira. Watch errors for commands
   Kythira refuses.

**Rollback:** make the old server Kythira's replica (*Out of Kythira by
replication*, below): `REPLICAOF <kythira front end> <port>` on it, with
`masteruser`/`masterauth` naming a Kythira user allowed `SYNC`, `PSYNC`
and `REPLCONF`. It takes a full sync of what Kythira holds and follows
from there, so the way back is the same short cut-over in reverse. Set it
up right after the cut-over and keep it running through the rollback
window: the old server then stays current.

### Into Kythira by bulk copy (ElastiCache, MemoryDB, or any server)

1. Prepare as above. On ElastiCache or MemoryDB, set
   `notify-keyspace-events` to `KEA` in the cache's parameter group before
   the copy (`CONFIG SET` is refused there): the copy then subscribes to
   changes and its final pass copies only what changed, and deletes what
   was deleted. Without notifications the final pass walks the whole
   source again (deviation M5).
2. Start the copy: `KYTHIRA.MIGRATE FROM rediss://<user>@<endpoint> IAM
   elasticache <region> <group> RATE 20000` (or `PASSWORD-ENV`), from a
   front end, or `kythira-redis-migrate copy FROM ... TO ... CHECKPOINT
   copy.ckpt` from a machine that reaches both. `RATE` and `BYTES` keep
   the source's latency where you want it.
3. Wait for the walk to end. With notifications, the job keeps catching
   up until `THRESHOLD` or fewer keys changed (`keys-changed-left`); then
   it ends.
4. Verify under writes: `KYTHIRA.MIGRATE VERIFY ... SAMPLE 10000`. Keys
   that change between the two reads show as differences; they should be
   few and different each time.
5. Cut-over: stop writes on the source (`CLIENT PAUSE <ms> WRITE` on
   every primary). Run the copy again with `ON-CONFLICT replace`: with
   notifications it is quick; without, it is a full second walk. Then
   `KYTHIRA.MIGRATE VERIFY ... FULL`, which must report `keys-missing`,
   `keys-extra` and `keys-differing` all 0. Keys deleted on the source
   since the first walk show as `extra` without notifications: delete
   them on Kythira (the verify names them) and verify again.
6. Repoint the clients; resume.

**Rollback:** `KYTHIRA.MIGRATE TO` back to the old cache (*Out of
Kythira by bulk copy*), with the same short write stop. To shorten it,
run the copy back once right after the cut-over and again before the
switch back, so the second only carries recent changes; Kythira publishes
no keyspace notifications, so its final pass is always a full walk.

### Into Kythira from an RDB file (any source, including backups)

1. Prepare as above, and run `KYTHIRA.RDB IMPORT <file> DRYRUN` on the
   file you will import.
2. Stop writes on the source (or accept losing writes after the file),
   then take the file: `BGSAVE` on Redis or Valkey (`LASTSAVE` changes
   when it is done), or an ElastiCache or MemoryDB snapshot exported to S3
   (*ElastiCache and MemoryDB*, below), copied down to
   `KYTHIRA_REDIS_MIGRATION_DIR` on a front end.
3. `KYTHIRA.RDB IMPORT <file> WAIT` (add `DB 0` for a file with several
   databases, or `PREFIX`). With the tool: `kythira-redis-migrate import
   <file> TO <kythira>`. Both load the file's function libraries
   (`functions-loaded` in the job's counts).
4. Verify against the source if it is still up and still stopped:
   `KYTHIRA.MIGRATE VERIFY ... FULL`. Otherwise compare the import's
   counts with the dry run's.
5. Repoint the clients; resume.

**Rollback:** `KYTHIRA.RDB EXPORT` (or the tool's `export`) with the
version the old side reads, and load it there: copy it over the
`dump.rdb` of a stopped Redis or Valkey, or seed a new ElastiCache cache
or MemoryDB cluster from S3. Writes made on Kythira after the export are
lost, so stop writes for the export, as for the import.

### Out of Kythira by replication (to self-managed Redis or Valkey)

1. Prepare the target server: empty, version 7.0 or later (set
   `KYTHIRA_REDIS_REPL_RDB_VERSION=10` on the gateway for Redis 7.0), with
   `masteruser`/`masterauth` naming a Kythira user allowed `SYNC`, `PSYNC`
   and `REPLCONF`, and TLS settings (`tls-replication yes`) if Kythira
   listens with TLS.
2. On the target: `REPLICAOF <front end> <port>`. The front end must hold
   a replica of every group (a data node with every group); elsewhere the
   sync ends with an error naming a group it does not hold.
3. Watch `INFO replication` on that front end: the replica's `state`,
   `offset` and `lag`. `WAIT 1 <ms>` on Kythira returns once it
   acknowledged.
4. Verify while it runs: `kythira-redis-migrate verify FROM <kythira> TO
   <target> SAMPLE 10000` (Kythira is the reference).
5. Cut-over: `CLIENT PAUSE <ms> WRITE` on any Kythira front end (*Stopping
   writes*); `WAIT 1 <ms>`
   until it returns 1; `kythira-redis-migrate verify ... FULL`; `REPLICAOF
   NO ONE` on the target; repoint the clients.

The stream orders writes per key, not across keys (deviation M1), and a
resumed link may replay a few writes (M2): neither changes the final
state, which is what the verify checks.

**Rollback:** replicate back in: `REPLICAOF <target> <port>` on a Kythira
front end (*Into Kythira by replication*), after `FLUSHALL` on Kythira.

### Out of Kythira by bulk copy (to any server)

1. Prepare the target: empty or with keys you mean to keep, a user that
   may `RESTORE` (or `SET`/`HSET`/`SADD`/`RPUSH`/`RENAME`).
2. `KYTHIRA.MIGRATE TO <endpoint> ... RATE 20000` from a front end, or the
   tool's `copy FROM <kythira> TO <target>`.
3. Verify under writes with `SAMPLE`.
4. Cut-over: `CLIENT PAUSE <ms> WRITE` on any Kythira front end; run the
   copy again with
   `ON-CONFLICT replace` (a full second walk); `VERIFY ... FULL`; delete
   on the target the keys the verify names `extra` (deleted on Kythira
   since the first walk); repoint the clients.

**Rollback:** bulk copy back in (*Into Kythira by bulk copy*).

### Out of Kythira to an RDB file

1. Stop writes on Kythira (an export is consistent per group, not across
   groups, deviation M3: writes during it may be in one group's part and
   not another's).
2. `KYTHIRA.RDB EXPORT <file> VERSION <v> WAIT` on a front end that holds a
   replica of every group, or the tool's `export <file> FROM <kythira>
   VERSION <v>`. `VERSION 10` for Redis 7.0 and the Redis OSS 7.1 engines
   of ElastiCache and MemoryDB, `11` for Redis 7.2 and Valkey 7.2-8.x,
   `12` for Redis 7.4 and later, `80` for Valkey 9.
3. Load it: replace `dump.rdb` of a stopped server and start it, or seed a
   new ElastiCache cache or MemoryDB cluster from S3.
4. Verify the loaded server against Kythira (`FULL`), repoint the clients.

**Rollback:** import the old side's file back (*Into Kythira from an RDB
file*), or, if Kythira was left untouched with writes stopped, re-enable
writes on Kythira and repoint the clients.

## ElastiCache and MemoryDB

- **Blocked commands.** Both services refuse `SYNC`, `PSYNC`, `REPLICAOF`,
  `SLAVEOF`, `CONFIG` (most of it), `BGSAVE`, `SAVE`, `DEBUG` and
  `MIGRATE`, so they cannot be a replication source or replica, and the
  bulk copy reads them with `SCAN`/`DUMP`/`PTTL` and writes them with
  `RESTORE`. Kythira recognises them by their endpoint names and refused
  `CONFIG` and records it in the job's `peer` option.
- **Notifications.** `CONFIG SET notify-keyspace-events` is refused: set
  the parameter `notify-keyspace-events` to `KEA` in the cache's parameter
  group (a custom group for a node-based cache; MemoryDB parameter groups
  likewise) so that a bulk copy in can catch up from changes instead of a
  second full walk. ElastiCache Serverless has no such parameter.
- **Backups through S3.** Take a snapshot (`aws elasticache
  create-snapshot`, `aws memorydb create-snapshot`), export it to a bucket
  in the same region (`copy-snapshot --target-bucket`), and download the
  `.rdb` files (one per shard for a cluster-mode cache; import each).
  To seed a cache from Kythira's export, upload the file to a bucket in
  the cache's region and name it in `--snapshot-arns` of
  `create-replication-group` (ElastiCache) or `create-cluster`
  (MemoryDB). Both directions need the service allowed on the bucket by
  a bucket policy naming its regional service principal,
  `<region>.elasticache-snapshot.amazonaws.com` or
  `<region>.memorydb-snapshot.amazonaws.com`, with `s3:GetObject`,
  `s3:ListBucket` and `s3:GetBucketAcl` (and `s3:PutObject` and the
  multipart actions for an export); *Exporting an RDB file* in
  redis-gateway.md has the policy. The caller exporting a snapshot needs
  `s3:ListAllMyBuckets` as well.
- **RDB versions.** The Redis OSS 7.1 engines of both services write and
  read RDB 10; MemoryDB's Valkey 7.3 writes RDB 11; ElastiCache's Valkey
  9.1 writes Valkey's version 80. Kythira reads all of them; export with
  the version the target engine reads.
- **Databases.** MemoryDB and cluster-mode ElastiCache have database 0
  only; a cluster-mode-disabled ElastiCache cache has 16, and its backup
  carries them all (import `DB 0`, or one database per prefix).
- **IAM authentication.** For an IAM-enabled user (`authentication-mode
  Type=iam`), pass `USER <user id> IAM elasticache <region> <replication
  group>` (`elasticache-serverless <cache>`, `memorydb <cluster>`) with
  `TLS`: the gateway or tool signs a token from its AWS credentials for
  each connection (a token lasts 15 minutes; the connection outlives it).
  The signing identity needs `elasticache:Connect` or `memorydb:Connect`
  on the cache and the user.
- **TLS.** Both services present certificates from public roots, so `TLS`
  without `CACERT` works with the system's trust store.
- **Checked against the real services** by the dispatch-only bundle
  `.github/workflows/redis-migration-interop.yml`
  (`services/redis/migration-interop/README.md`): backups into Kythira,
  bulk copy both ways under writes as IAM users, Kythira's exports
  seeding new caches, each verified. CI imports four checked-in backups
  of both services on every build.

## Cluster membership

A self-managed Redis Cluster or Valkey Cluster of a pinned version can
also migrate without any of the paths above: Kythira joins it as one or
more **members** (`KYTHIRA.CLUSTER JOIN`), and slots move from the Redis
primaries into the members and back (`KYTHIRA.CLUSTER IMPORT` /
`EXPORT`) one step at a time. Cluster clients keep their seed list and
are sent on with `-ASK` and `-MOVED` as between two Redis nodes, so
nothing is repointed and writes never stop. This is phase B of the spec
(tasks 12-16); the runbook, the pinned versions and the failure handling
are in [redis-cluster-membership.md](redis-cluster-membership.md).

Managed services (ElastiCache, MemoryDB) do not admit outside cluster
members, and standalone or Sentinel setups have no cluster bus: use the
paths above for those. A source Redis Cluster is read per primary by the
bulk copy, and the tool writes a cluster-mode target slot by slot.

## Deviations from Redis

| Id | Deviation | What it means for a migration |
|---|---|---|
| M1 | As a replication primary, Kythira orders the stream per group (per key), not globally | A replica can briefly show a cross-key order no Kythira reader could; the final state is the same |
| M2 | A `PSYNC` resume may resend a few idempotent absolute writes | A reconnecting replica may apply a write twice; every streamed write is absolute, so nothing changes |
| M3 | Exports without the snapshot build are consistent per group, not across groups | Stop writes for an export you need consistent across keys; the file's `kythira-consistency` field says `per-group` |
| M5 | Bulk copy without keyspace notifications needs writes stopped for an exact final state | Without notifications the final pass is a second walk, and keys deleted since the first show as `extra` in the verify |

M4 (a Kythira member is a primary with no replicas) and M6 (an export
deletes moved keys without the snapshot build) belong to cluster
membership; see [redis-cluster-membership.md](redis-cluster-membership.md).

## Building

The tooling is behind `CONFIG_REDIS_MIGRATION` (Requirement 16.1), off by
default until the migration path tests pass. With it on, `redis_gateway_node`
accepts `KYTHIRA.RDB`, `KYTHIRA.MIGRATE`, `REPLICAOF`/`SLAVEOF`, `SYNC`,
`PSYNC` and `REPLCONF`, runs job workers and takes the `migration` role,
and `kythira-redis-migrate` is built beside it. Off, those commands answer
as unknown (they still appear in `COMMAND`, whose table is the same in
every build), `KYTHIRA_REDIS_ROLES=migration` stops the node at start, and
the tool is not built; `ROLE` and `WAIT` answer either way. It needs no
other dependency: the RDB codec, LZF and CRC64 are in-tree. The CI
configurations that test the tooling (`configs/ci_full_defconfig`,
`ci_dynamodb_defconfig`, `nightly_defconfig`) turn it on, and so does the
image the container scenarios use (`redis_gateway_node_snapshot`).
