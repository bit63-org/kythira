# Joining a Redis Cluster as a member

Kythira can join a self-managed Redis or Valkey Cluster as one or more
**members**: nodes that speak the cluster bus as primaries do. Slots then
move from the Redis nodes into a member, and back, one step at a time,
while cluster clients keep running against the same seed list. They are
sent on with `-ASK` while a slot moves and with `-MOVED` once it has
moved, as they would be between two Redis nodes. Nothing has to be
repointed and nothing stops.

This is phase B of `.kiro/specs/redis-migration-tooling/` (Requirement
15, tasks 12-16). Phase A's paths (RDB files, replication, bulk copy,
verify; see `doc/redis-migration.md`) need no cluster bus and are the
ones to use for managed services and for standalone servers.

## When it applies

| Source | Use |
|---|---|
| Self-managed Redis Cluster or Valkey Cluster of a pinned version (below) | Membership (this guide) |
| ElastiCache or MemoryDB, cluster mode or not | Phase A. Managed services do not admit outside cluster members, and `JOIN` refuses them |
| A standalone Redis or Valkey server, or a Sentinel setup | Phase A |
| A cluster of a version that is not pinned | Upgrade the cluster to a pinned version first, or use phase A |

## Supported versions

The cluster bus is internal to Redis. Its protocol version has been `1`
since Redis 4.0 in both projects and grows by flag-gated, additive
extensions, but Redis 8 and Valkey 9 give extension id 4 different
meanings. Kythira therefore decodes each peer by its server and version,
and only joins clusters of a pinned version:

| Server | Versions | Extensions Kythira sends | Extensions it reads |
|---|---|---|---|
| Redis | 7.2, 7.4 | 0-3 | 0-3 |
| Redis | 8.0, 8.2, 8.4 | 0-3 | 0-3, 4 (`INTERNALSECRET`) |
| Valkey | 7.2, 8.0, 8.1 | 0-3 | 0-3 (the light pub/sub header is not advertised) |
| Valkey | 9.0 | 0-3 | 0-7 |

Patch releases of a pinned minor version are accepted. CI runs the
whole membership scenario (join, import under redis-py and go-redis
cluster clients, a Redis failover while the member votes, gateway kills,
a layer split and merge, export, leave) against every row, with Docker
and with rootless Podman (`services/redis/tests/docker/cluster_member_chaos_test.cpp`).
Redis 7.0 and older, 7.x and 8.x minors not listed, and `unstable`
branches are refused.

### The upgrade rule

- **Every node runs the same version when a member joins.** `JOIN` reads
  `INFO server` on every node and refuses a cluster in the middle of an
  upgrade ("the nodes run different versions ... finish the upgrade
  first").
- **The dialect is fixed at join.** The member record keeps the server and
  version it joined with. Upgrading the Redis nodes while a member is in
  the cluster is not supported: export the member's slots back, `LEAVE`,
  upgrade the Redis nodes, and join again. Patch upgrades within a pinned
  minor version are the exception; the bus does not change between them.
- **A new Redis or Valkey release is supported only once a Kythira
  release pins it.** Pinning a version is a task with its own captured bus
  traffic (`services/redis/tests/golden/cluster_bus/`) and membership test
  runs, and it updates the table above, the design's table and
  `redis_bus_pinned_versions`. Upgrade Kythira first, then the cluster.
- **Upgrading Kythira's own nodes** while members exist follows Kythira's
  rolling upgrade: a gateway restarted with a newer build takes the member
  over like any other gateway, because the member's state is in the
  catalog, not in the gateway.

## Building and configuring

Membership is built with `CONFIG_REDIS_CLUSTER_MEMBER` (default `y`;
needs `CONFIG_REDIS_GATEWAY_CLUSTER`). A build without it refuses to start
with `KYTHIRA_REDIS_CLUSTER_BUS_PORT` set. Member records and their
leases live in the migration job store, which every gateway must share:
the catalog group (`KYTHIRA.FORMAT UPGRADE 4`).

On each gateway that may hold a member:

| Variable | Meaning |
|---|---|
| `KYTHIRA_REDIS_CLUSTER_BUS_PORT` | First cluster bus port this gateway runs members on. Unset or 0: it holds none, and refuses `JOIN` |
| `KYTHIRA_REDIS_CLUSTER_BUS_PORTS` | How many bus ports from that one (default 4), one per member it can hold |
| `KYTHIRA_REDIS_CLUSTER_ANNOUNCE` | The `host:port` the member announces to clients. Unset, the gateway's own RESP address; with no IP literal the member announces the address it reaches the cluster from |
| `KYTHIRA_MIGRATE_*` | Passwords named by reference (`PASSWORD-ENV`, `AUTH-PASSWORD-ENV`). Set the same variable on every gateway with a bus port, since any of them may take a member over |

Give at least two gateways bus ports, so a member has somewhere to go
when its gateway fails. The bus ports must be reachable from every Redis
node, and the client port from every cluster client. Members work with
either key space; `KYTHIRA_REDIS_KEYSPACE=slot` keeps a slot's keys in
one range, which makes exports cheaper.

## Runbook

All `KYTHIRA.CLUSTER` subcommands are admin commands (ACL category
`@admin`). Run them on any Kythira gateway.

### 1. Join

```
KYTHIRA.CLUSTER JOIN <host:port> [MEMBERS n] [USER u]
    [PASSWORD-ENV KYTHIRA_MIGRATE_X | PASSWORD-FILE f | PASSWORD p] [TLS ...]
```

`<host:port>` is any node of the Redis Cluster. `JOIN` reads `CLUSTER
NODES` and `INFO server` from every node, checks the versions, reads
`cluster-node-timeout`, and starts `n` members (1-16, default 1) named
`kythira-1` ... `kythira-n` in the human nodename and hostname
extensions, so `CLUSTER NODES` on a Redis node tells them apart. It
answers with the members' node ids. Name the password by reference
(`PASSWORD-ENV` or `PASSWORD-FILE`): an inline password stays in the one
gateway's memory, so no other gateway could take the member over.

Check that every Redis node lists each member as `connected`:

```
redis-cli -c -h <redis node> CLUSTER NODES
```

`KYTHIRA.CLUSTER MEMBERS` lists each member's job record: its state,
`lease-owner` (the gateway holding it) and options, among them `slots`
(what it owns), `import` and `export` (what is left to move), `address`,
and `import-error` / `export-error` (the last failure).

A member is a primary with no replicas (deviation M4). Kythira keeps it
available by itself: its record has a lease of a third of
`cluster-node-timeout`, renewed four times a lease, and when the holding
gateway stops renewing it another gateway with a free bus port takes
the member over, at its own address, well before the Redis nodes would
mark it `FAIL`. A gateway that cannot renew stops speaking for the
member before its lease can run out.

### 2. Import slots

```
KYTHIRA.CLUSTER IMPORT <slots> [TO <member id>] [STEP n] [BATCH keys]
    [RATE keys/s] [AUTH-USER u] [AUTH-PASSWORD-ENV v | AUTH-PASSWORD-FILE f]
```

`<slots>` is a list like `0-5460,10000`. The member (the first, or the
one named with `TO`) imports them `STEP` slots at a time (1-1024,
default 1): each slot goes `IMPORTING` on the member and `MIGRATING` on
the Redis node that owns it, the Redis node `MIGRATE`s its keys to the
member in batches of `BATCH` keys, and every node is then told the
member owns the slot under a new config epoch. `AUTH-USER` and
`AUTH-PASSWORD-*` name the Kythira user the Redis nodes' `MIGRATE` logs
in as; the password must be named by reference (an inline
`AUTH-PASSWORD` is refused).

What is left to import is in the member record, so a takeover resumes
where the last holder stopped. Before the first step, an import sets
`cluster-allow-replica-migration no` on every node, and it never empties
a Redis primary into a member that owns nothing yet: Redis makes a
primary left with no slots a replica of the node that took them, which a
member cannot feed.

`STEP 1` is the gentlest; `STEP 1024` moves a whole Redis Cluster in
seconds. Valkey 8 and later wait for their replicas on every `SETSLOT`,
so a whole Valkey cluster takes about a minute.

### 3. Run on Kythira

Once a member owns slots, the gateway holding it serves them from
Kythira's data layer like any other keys: replicated by Raft, split and
merged with Kythira's layers. `CLUSTER NODES`, `SLOTS`, `SHARDS`, `INFO`,
`MYID` and `MYSHARDID` on that gateway answer as the member sees the
cluster. A key in a slot a Redis node owns gets `-MOVED` there. Any
other Kythira gateway with a bus port sends cluster clients on to the
holder with `-MOVED` (or `-TRYAGAIN` while a takeover is in progress).
During a Redis primary's failover the member votes as a primary does,
one vote per epoch, and its vote state is in the catalog so a takeover
cannot vote twice.

### 4. Export slots (optional, to move back)

```
KYTHIRA.CLUSTER EXPORT <slots> TO <redis primary node id> [FROM <member id>]
    [STEP n] [BATCH keys] [RATE keys/s]
```

The reverse of an import: the member's gateway `DUMP`s each batch, sends
it to the Redis primary as `RESTORE-ASKING`, and deletes it. Clients
asking for a moved key get `-ASK` to the Redis node; a command on a key
whose batch is in flight waits for the batch (up to 2 s, then
`-TRYAGAIN`).

### 5. Leave

```
KYTHIRA.CLUSTER LEAVE
```

Refused while a member owns slots. Otherwise the members stop and every
Redis node is told to `CLUSTER FORGET` them. If that round fails part
way (a node unreachable), run `LEAVE` again: within the hour it finishes
forgetting the members the last one stopped. Check `DBSIZE` on the Kythira side first if the keys
should all be back in Redis.

## When things go wrong

| Symptom | Cause and what to do |
|---|---|
| `ERR this gateway serves no cluster members` | `KYTHIRA_REDIS_CLUSTER_BUS_PORT` is unset on the gateway the command ran on |
| `... is not a supported cluster bus version` | The cluster runs a version outside the table. Upgrade it to a pinned version or use phase A |
| `managed services do not admit outside cluster members` | ElastiCache or MemoryDB: use phase A |
| `MEMBERS` shows an import or export error on a slot | The member records the error and drops the slot from what is left. Fix the cause (for an import, usually the `MIGRATE` user's ACL or password on the Kythira side) and `IMPORT` or `EXPORT` the slot again |
| A member is marked `fail` on Redis nodes | No gateway with a free bus port could hold it within `cluster-node-timeout`. Start one. No replica can take a member's slots, so the Redis nodes clear the flag once the member answers again, as for any primary nobody failed over |
| Clients get `-TRYAGAIN` for a while after a gateway dies | The takeover is in progress; it lasts at most about a lease (a third of the node timeout) |

## Deviations

From `.kiro/specs/redis-migration-tooling/design.md`, the two that
apply to membership:

- **M4**: a Kythira member is a primary with no Redis replicas. Kythira
  keeps it available internally (a fenced lease any gateway can take
  over) instead.
- **M6**: a slot export without the snapshot isolation build deletes a
  moved batch without `WATCH`. Commands through the member's gateway hold
  their keys until they have run and a batch waits for them; a write that
  reaches the data layer another way and takes longer than the 100 ms
  grace to apply can still be lost.

## Licence position

The cluster bus is implemented from the published Redis Cluster
specification and from captured traffic between pinned versions, without
copying Redis or Valkey source. Valkey and Redis 7.2 are BSD; later Redis
versions are under RSALv2/SSPLv1/AGPLv3, which is why behaviour, not
code, is the reference.
