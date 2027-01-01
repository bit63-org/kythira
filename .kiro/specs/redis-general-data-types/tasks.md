# Implementation Plan

## Status: 29/58 tasks complete (phase 1: 19/23, phase 2: 10/15, phase 3: 0/20)

Each task is one PR unless noted. After every task, a cluster that sets
no new option behaves exactly as before: same commands, formats, metrics
and tests. Phase 2 starts when Clark prioritises it; its first task
finishes tier 3 (blocking list commands), as the requirements'
introduction explains. Phase 3 (the rest of Redis) follows phase 2.
Migration to and from real Redis (RDB files, `REPLICAOF`, `PSYNC`, bulk
copy) is its own spec, `.kiro/specs/redis-migration-tooling/`, which
needs only phase 1 and task 43 (the RDB value codec).

The shared layer pieces (layer identity, route cache, layer membership
group, authenticated-call handoff) are built by
`.kiro/specs/kinesis-independent-layers/`. A task here that needs one
before that spec has built it builds it to that spec's design, in core,
so that both services use one implementation.

## Task dependency graph

```
0 ─ 1 ─ 2 ─┬─ 3 ─ 4 ─┬─ 6 ─────────┐
           │         5            │
           ├─ 7 ─ 8 ─ 9 ─ 10 ─ 11 ─┤
           └─ 12 ─ 13 ─────────────┼─ 14 ─────────────┐
15 ─ 16 ─ 17 ─ 18 ─ 19 ─ 20 ───────┴──────────────────┼─ 21 ─ 22
                                                       │
phase 2:  23 ─┬─ 24                                    │
              ├─ 25 ─ 26 ─ 27 ─ 28                      │
              ├─ 29 ─ 30                               │
              ├─ 31                                    │
              └─ 32 ─ 33 ─────────── 34 ─ 35 ─ 36 ──────┘

phase 3:  37 ─ 38   39 ─ 40   41   42   43   44   45 ─ 46   47   48
          49   50   51   52   53 ─── 54 ─ 55 ─ 56
```

Tasks 15-20 (layers) do not depend on 1-14 (commands) and can run in
parallel with them; 20's workload uses whatever commands have merged and
is extended as the rest land.

## Phase 1 — tiers 1 to 3

- [x] 0. Spec, and the earlier spec's non-goals
  - This spec; `redis-compatible-kv` Non-Goals no longer list transactions
    (shipped by `multi-raft-transactions`) and point here for the goals
    this spec takes over
  - _Requirements: introduction_

- [x] 1. Command registry, `exec` record and command time
  - `services/redis/tools/redis_commands.yaml` → generated
    `redis_command_ids.hpp` with a CI freshness check
  - Format `0x03`: `exec`, `range_delete`, `format_gate`,
    `remove_members` records; codec, fuzz target, golden fixtures
  - `_applied_time_ms` in the memory state machine, snapshot marker
    `KRV3`, split/absorb carry it
  - Unit tests: codec round trip, old formats unchanged, monotonic floor
  - Server identity: `server_name:kythira`, `kythira_version`,
    a plain compatibility `redis_version`/`HELLO version` with
    `KYTHIRA_REDIS_COMPAT_VERSION`, `standalone` mode outside the Cluster
    compatibility mode; golden replies updated
  - _Requirements: 1.5-1.7, 2.1-2.6, 14.1, 14.2, 14.6_

- [x] 2. Format level and gate
  - Level in every node's health answer; `KYTHIRA.FORMAT STATUS|UPGRADE`;
    gate apply, inheritance through split, refusal before gate, stop on a
    record above the binary's level
  - In-process test: three nodes, one old-level binary blocks the gate
  - _Requirements: 14.3-14.5_

- [x] 3. Tier 1 string commands (memory store)
  - `INCR` family, `INCRBYFLOAT`/`HINCRBYFLOAT` in binary128 with the
    in-tree decimal conversion and amd64/arm64 golden replies (D1), `SET` options, `SETNX`, `PSETEX`,
    `GETSET`, `GETDEL`, `GETEX`, `APPEND`, `SETRANGE`, `TYPE`, `UNLINK`
    (one key), `TOUCH`, `OBJECT ENCODING`; replies from `apply()`
  - Size limit on resulting value; `COMMAND INFO`/`DOCS` key specs for
    every command so far
  - Add counters and `SET NX` locks to task 20's workloads
    (`redis_layer_paths_test`, `layer_paths_chaos_test`), checking exact
    counter totals and that no lock is held twice
  - _Requirements: 1.3, 3.1-3.6, 3.8, 3.9_

- [x] 4. Expiry family
  - `EXPIRE`/`PEXPIRE`/`EXPIREAT`/`PEXPIREAT` with `NX|XX|GT|LT`,
    `PERSIST`, `PTTL`, `EXPIRETIME`, `PEXPIRETIME`; past deadline deletes;
    sweep vs `EXPIRE`/`PERSIST` race test
  - _Requirements: 4.1-4.4_

- [x] 5. Mutability policy and ACL categories
  - ACL file: categories, single commands, `%R~`/`%W~`/`~` scopes,
    mutable prefixes; today's roles as category sets; old lines parse
    identically (golden ACL fixtures)
  - Mutable-key bitmap in `exec`, decided in `apply()`; racing-writer test
  - Rolling-upgrade note in the docs
  - _Requirements: 5.1-5.4, 15.1-15.4_

- [x] 6. Multi-key commands
  - Planner: one group → one `exec`; several → transaction; else
    `-CROSSSLOT`; stale-epoch re-plan
  - `RENAME`, `RENAMENX`, `COPY [REPLACE]`, `MSETNX`, multi-key
    `DEL`/`UNLINK`/`EXISTS`; tests on single-group, cross-group,
    no-transaction builds, and a split between routing and submission
  - Add cross-shard `RENAME` to task 20's workloads, checking the key
    moves whole and exactly once
  - _Requirements: 3.7, 6.1-6.6_

- [x] 7. Typed value model and hashes
  - `redis_value` with chunked collections; `WRONGTYPE`; empty collection
    deletes the key; collection limits; incremental size accounting;
    shared-handle reads for `HGETALL`
  - Every hash command; `HSCAN` waits for task 12 (registered then)
  - Determinism test across two replicas on random streams
  - Add hashes to task 20's workloads, checking every field and the
    key's type
  - _Requirements: 9.1-9.6, 10.1, 10.2_

- [x] 8. Sets
  - Every set command; `SPOP` as leader-picked `remove_members`;
    multi-key set ops through task 6's planner
  - _Requirements: 9.5, 11.1_

- [x] 9. Lists (non-blocking)
  - Every non-blocking list command; O(1) ends; `LMOVE`/`RPOPLPUSH`
    through the planner; blocking forms stay unknown
  - Add lists to task 20's workloads, checking order and length
  - _Requirements: 12.1-12.3_

- [x] 10. Typed values on the engine store
  - Header and element rows, key codec escaping, split/absorb moving a
    key's rows together, snapshot marker; file store refusal and an
    unchanged file-store golden test
  - Engine-chaos scenario gains hashes and lists in its history
  - _Requirements: 13.1-13.3_

- [x] 11. Typed values in transactions and MVCC
  - Prepare evaluates, intent holds the resulting value, commit installs;
    typed commands in `MULTI`; `WATCH` on typed keys
  - MVCC chunk sharing between versions; GC frees unshared chunks; bank
    and write-skew tests extended with hashes
  - _Requirements: 13.4-13.6_

- [x] 12. SCAN family
  - Cursor table on the front end, cursor encoding, idle expiry, forward
    to issuer, `invalid cursor`; per-group pages on the data side with
    pattern, type and prefix filtering; literal-prefix narrowing
  - `SCAN`, `HSCAN`, `SSCAN`, `KEYS` (admin, bounded), `RANDOMKEY`
  - Tests: iteration across splits, merges and leader changes returns
    every stable key exactly once; filtered keys never leak
  - Add a long `SCAN` to task 20's workloads that spans layout steps,
    checking every stable key appears exactly once and no step answers
    `invalid cursor`
  - _Requirements: 7.1-7.8_

- [x] 13. Admin tools and introspection
  - `KYTHIRA.DELPREFIX` (bounded range deletes, lock resolution),
    `FLUSHDB`/`FLUSHALL` behind `KYTHIRA_REDIS_ALLOW_FLUSH`,
    `KYTHIRA.USAGE`, `MEMORY USAGE`, exact `DBSIZE`, `INFO keyspace`,
    `commandstats`, `errorstats`, `SLOWLOG`; audit lines
  - _Requirements: 8.1-8.6, 22.1-22.3_

- [x] 14. Phase 1 conformance suites
  - Seeded command generator and recording format; differential runs
    against Redis 7.2 and Valkey 8 containers in RESP2 and RESP3 with the
    difference table; redis-py, go-redis and ioredis subsets; history
    checker on counters, locks, lists and hashes under kills and
    partitions; rolling-upgrade scenario through the format gate
  - Docker and rootless Podman, service names, `container_runtime()`
  - _Requirements: 1.4, 23.1-23.6_

- [x] 15. Layer roles and the in-process split of the code
  - `KYTHIRA_REDIS_ROLES` parsing and start-time validation, roles in
    `INFO` and metrics, `kythira_node` per-module roles
  - Move dispatch, authorization, planning and the coordinator into
    `redis_front_end` behind `redis_front_end_access`; data access behind
    `redis_data_access` with the local implementation only; co-located
    wiring in `redis_serving.hpp`
  - Baseline measurement of co-located latency and throughput before and
    after; every existing test unchanged
  - _Requirements: 16.1-16.7, 24.4_

- [x] 16. Data-layer API and front ends without data
  - `redis_data_service` on the internal listener (`KYTHIRA.DATA
    PROPOSE|READ|PAGE|ROUTE|ROUTES`), one-hop rule, epochs; route cache;
    `remote_data_access`; `KYTHIRA_REDIS_DATA_NODES` via `net_resolve`
  - Handler tests over local and remote access against an in-process data
    cluster; differential suite in a front-end/data split layout
  - `PAGE` arrives with `SCAN` (task 12), as a `handle_data` subcommand
    beside `READ`; nothing on main pages yet
  - _Requirements: 18.1-18.6_

- [x] 17. Gateway apart from the front end, and layer identities
  - `KYTHIRA.CALL` authenticated calls, connection pinning and re-pinning,
    `MULTI` batches and watch tokens, drain; layer identities and role
    checks on every internal command; internal user only between
    co-located nodes; refuse non-co-located roles without TLS; rotation
  - Revocation lists for layer certificates are not checked yet; the
    Kinesis `route_guard` has the hook, and the RESP link can take it when
    a CRL source lands
  - _Requirements: 17.1-17.4, 19.1-19.5_

- [x] 18. Layer membership group and scaling
  - Gateways and front ends in the shared layer membership group
    (fixed voters, non-voting members); configuration and DNS fallback;
    front-end indexes for cursors; capacity policy over connections,
    commands per second and CPU through `quorum_manager`; drain before
    decommission
  - _Requirements: 20.1-20.3_
  - Status: membership is in (`redis_layer_membership.hpp`, the gateway's
    membership round, `cmd/redis_gateway_node/redis_membership_group.hpp`):
    the group on `KYTHIRA_REDIS_MEMBERSHIP` voters with other members
    reaching it through `KYTHIRA.MEMBERS`, DNS and configuration fallback,
    load reports, drain through `KYTHIRA.LAYERS`, and front-end indexes in
    the group with the cursor layout. The capacity loop is in too
    (`cmd/redis_gateway_node/redis_layer_capacity*.hpp`,
    `KYTHIRA_REDIS_CAPACITY_*`): the group's leader runs the shared
    controller with `layer_capacity_policy` over one layer through the
    Docker quorum manager, and drains a member through the group before
    decommissioning it. Other providers (ASG, MIG, VMSS and the rest) are
    not wired to the Redis settings yet.

- [x] 19. Migration operations and runbook
  - `KYTHIRA.EVACUATE`, refuse to start without `data` while holding
    replicas, front-end drain waiting for cursors up to a bound, adding
    `data` as learner then promote
  - Runbook for each split and merge, with checks and reversal
  - _Requirements: 21.1-21.6_

- [x] 20. Layer migration path tests
  - In-process, each path in both directions under the mixed workload
    (counters, `SET NX` locks, hashes, lists, cross-shard `MSET` and
    `RENAME`, a long `SCAN`): gateway split/merge; front-end split/merge;
    data split/merge; gateway+front end vs data; co-located → three-way →
    co-located with a stop and reversal midway
  - Checks: no lost or doubled acknowledged write, exact counter totals,
    transaction atomicity, every `SCAN` complete without duplicates,
    types and deadlines intact
  - docker-chaos scenario of the full path both ways, killing one node per
    layer, on Docker and rootless Podman; co-located measurement row
  - _Requirements: 21.5, 24.1-24.4_
  - Done with the commands that have shipped: `SET`, `SETEX`, cross-shard
    `MSET` and `MULTI`/`EXEC`, checked for lost or torn writes, atomicity
    and deadlines (`redis_layer_paths_test`, `layer_paths_chaos_test`,
    the "Task 20" row in `doc/redis-layers.md`). Tasks 3, 6, 7, 9 and 12
    each add their commands to both workloads as they ship.
  - The paths found bugs, fixed here: a node that had left the data
    layer answered `KYTHIRA.DATA ROUTES` with an empty table; an
    evacuation off a node that was down never reported done, and never
    started while any listed data node was silent; a node without
    `data` passed another node's internal `KYTHIRA.EVACUATE` on to a data
    node; STATUS took any answer at a peer's address for that peer's
    view; and a joining node took its voter count from `KYTHIRA_PEERS`.
  - Follow-up: a joining node that runs `gateway` and `front_end` serves
    clients only once it holds the groups, because a node with `data`
    attaches no remote half; the runbook keeps it out of rotation until
    then. Attaching the remote half until its first replicas arrive
    would let it serve at once.
  - Follow-up (shared transport): `bounded_resolver` hands out a peer's
    last-seen Raft address once its name stops resolving, and remembers
    failed lookups. A dead container's address handed to a new one is
    then dialled under the dead peer's name, and a peer that just
    started can stay unresolvable for a moment. TLS hostname checks
    refuse the wrong peer; plaintext does not. The evacuation controller
    now checks the node id in each STATUS answer, and an operator runs
    START again for a peer that missed it.
  - Follow-up: with the CPU starved (three busy loops on four cores),
    about one in five in-process runs saw writes crawl for over 90 s
    after the gateway merge: plain SETs took 1-13 s each through the
    restarted front ends, and MSET and MULTI answered "outcome unknown"
    or "a shard did not prepare". With one busy loop, 8 of 8 runs
    passed. Find what makes a front end restarted beside running data
    nodes that slow under load (leader churn on the data groups is the
    first suspect).

- [ ] 21. Interoperability with ElastiCache and MemoryDB
  - CI (no spend): recorded ElastiCache (Valkey, Redis OSS) and MemoryDB
    transcripts of the generator's streams replayed against co-located
    and three-way layouts; ElastiCache access strings parsed against the
    ACL
  - Real-cloud bundle (dispatch-only, repository-variable switch): the
    smallest ElastiCache serverless cache and MemoryDB cluster with an
    in-VPC runner; re-record transcripts; client suites against AWS and
    Kythira compared; ElastiCache IAM auth tokens against `auth=iam`
    users; cost report; delete everything, including on failure
  - Each real-cloud run needs Clark's go in his own words
  - Spend deferred (Clark, December 1, 2026): billed by the hour while
    provisioned, so not scheduled until every other task in this phase
    is done and the run happens once. Each run still needs Clark's go
  - _Requirements: 25.1-25.3_

- [x] 22. Phase 1 documentation and default
  - `doc/redis-gateway.md`: command tables, difference table, mutability
    and categories, format gate procedure, layer guide (roles, which
    layer holds which secret, sizing), split/merge runbook link
  - `CONFIG_REDIS_GATEWAY_DATA_TYPES` defaults to `y`; module-off and
    boundary checks pass
  - _Requirements: 37.1-37.4_

## Phase 2 — finishing tier 3, then tiers 4 to 6

- [x] 23. Catalog group
  - One Redis-module Raft group on data nodes, created by a format gate;
    versioned `KYTHIRA.DATA CATALOG SINCE` watch; cluster settings in it;
    catalog replica moves in the evacuation path
  - Done: founded by `KYTHIRA.FORMAT UPGRADE 4` (level 4); `KYTHIRA.CATALOG`
    for cluster settings; a write replies once every gateway has
    refreshed to it. `SINCE` waits at most one second on the replica
    rather than parking the connection (no parked replies before task 24);
    caches refresh on demand and on a writer's `REFRESH`
  - _Requirements: 26.1, 26.4, 29.2, 32.1, 33.1_

- [x] 24. Blocking list commands
  - Key watches with leases on group leaders, wake on push, parked
    clients FIFO per front end, re-registration on route change, pop retry
    after renew; `BLPOP`, `BRPOP`, `BLMOVE`, `BRPOPLPUSH`, `BLMPOP`;
    non-blocking inside `MULTI`; behind `CONFIG_REDIS_GATEWAY_BLOCKING`
  - Tests: leader kill while clients are blocked loses no push
  - _Requirements: 27.1-27.5_
  - Done: `kythira/redis/redis_blocking.hpp` (parsing, the leader's watch
    table, the front end's FIFO of parked clients); the gateway parks a
    connection until the front end's blocking thread answers it. Watches
    and wakes are `KYTHIRA.DATA WATCH` / `WOKEN` subcommands (the design's
    `KYTHIRA.WOKEN`), and a leader wakes on any committed write naming a
    watched key, not only a push: a spurious wake costs one empty pop.
    `CONFIG_REDIS_GATEWAY_BLOCKING` defaults to on (no format changes).
    `redis_blocking_unit_test`, `redis_blocking_test` (cross-node wake,
    FIFO, timeouts, disconnect, leader cut off with six clients blocked),
    and a MULTI/commit case in `redis_gateway_txn_test`.

- [x] 24b. Blocking through a gateway without a front end
  - A gateway that calls front ends (`KYTHIRA_REDIS_ROLES` without
    `front_end`) parks the client itself and keeps one call per blocked
    client open at its pinned front end, or polls it; layer migration
    tests cover a client blocked while its front end moves
  - _Requirements: 27.1-27.4, 20_
  - Done: it polls. The gateway parks the client and its blocking thread
    tries the non-blocking forms through `KYTHIRA.CALL` every
    `_block_poll_interval` (100 ms), reading `LLEN` first so an empty list
    costs a read, not a log entry; the pinned front end may change between
    tries, so a front end's loss is just the next try going elsewhere. A
    front end without data registers watches at its advertised address.
    Every retry (not the first try) now reads lengths before popping, and a
    key whose watch cannot be registered is polled the same way. Test:
    `redis_gateway_txn_test` `blocking_commands_on_layers_apart`.

- [x] 25. Lua 5.1 overlay and sandbox
  - `vcpkg-overlays/lua51/` with deterministic number formatting, Redis's
    bundled libraries, licences recorded; sandbox, locked globals,
    instruction and allocation budgets; determinism tests across amd64
    and arm64 CI
  - _Requirements: 30.1-30.5, 37.2_

- [x] 26. Single-shard scripts
  - `EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO`, `SCRIPT
    LOAD|EXISTS|FLUSH`; declared-key rule; `script` record with body and
    seed; `redis.call` on the shared command evaluator; buffered writes;
    `-NOSCRIPT`; behind `CONFIG_REDIS_GATEWAY_SCRIPTING`
  - _Requirements: 28.1-28.3, 28.6, 28.7_

- [x] 27. Cross-shard scripts
  - Front-end execution inside a multi-Raft transaction, prepare-locked
    reads, buffered intents, retries, wall-time limit and `SCRIPT KILL`;
    `-CROSSSLOT` without transactions
  - _Requirements: 28.4, 28.5, 30.5_

- [x] 28. Functions
  - `FUNCTION LOAD|DELETE|LIST|FLUSH|DUMP|RESTORE|STATS`, `FCALL`,
    `FCALL_RO`; libraries in the catalog; flags, including
    `allow-cross-slot-keys` selecting the cross-shard path
  - _Requirements: 29.1-29.4_

- [x] 29. Pub/sub
  - `SUBSCRIBE`, `PSUBSCRIBE`, `PUBLISH`, `PUBSUB …`, RESP2 subscriber
    mode and RESP3 push; interest tables through the layer membership
    group or broadcast; channel ACLs and disconnect on revocation;
    output-buffer bounds; behind `CONFIG_REDIS_GATEWAY_PUBSUB`
  - _Requirements: 31.1-31.3, 31.5, 31.6_

- [x] 30. Sharded pub/sub and keyspace notifications
  - `SSUBSCRIBE`, `SUNSUBSCRIBE`, `SPUBLISH` via leader fan-out;
    `notify-keyspace-events` in the catalog; leader-only emission
    including sweep and eviction events; zero cost when off
  - `CONFIG GET|SET` ships with `notify-keyspace-events` only; script and
    cross-shard transaction writes and the `m`/`n` classes do not emit yet
  - _Requirements: 31.4, 32.1-32.4_

- [x] 31. Replicated ACL
  - `ACL` subcommands over catalog users, PBKDF2 at the front end,
    `#sha256` opt-in, Kythira rules in `SETUSER`, `ACL LOG` from the
    audit stream, file as bootstrap import
  - Tests of file → replicated and replicated → file, on co-located and
    split clusters; behind `CONFIG_REDIS_GATEWAY_REPLICATED_ACL`
  - Built and tested on co-located clusters; the split-cluster run of the
    two directions joins task 34's layer migration paths. Selectors and
    subcommand rules are refused
  - _Requirements: 33.1-33.6, 35.3_

- [ ] 32. Slot keyspace and the Cluster protocol compatibility mode
  - Second multi-Raft host keyed by slot, slot-aligned splits;
    `CLUSTER …`, `READONLY`, `READWRITE`, `ASKING`; topology mapped to
    gateways; optional `-MOVED`, `-ASK` during range moves; cross-slot
    rule; behind `CONFIG_REDIS_GATEWAY_CLUSTER`
  - Cluster-mode client subsets (redis-py `RedisCluster`, go-redis
    `ClusterClient`, Lettuce)
  - Built: `CLUSTER` as a one-node cluster per gateway over the ordered
    keyspace, `READONLY`/`READWRITE`/`ASKING`, the one-slot rule; the
    slot keyspace (`KYTHIRA_REDIS_KEYSPACE=slot`: multi_raft
    `routing_key`, state machines in routing order, slot-boundary
    splits), per-range topology, `COUNTKEYSINSLOT`/`GETKEYSINSLOT` and
    `-MOVED` (`KYTHIRA_REDIS_CLUSTER_REDIRECTS`). Remaining: `-ASK`
    during a range move and the client subsets (which wait on task 14's
    harness)
  - _Requirements: 34.1-34.5, 34.7_

- [x] 33. Keyspace migration
  - `KYTHIRA.KEYSPACE MIGRATE TO slot|ordered`: catalog state, dual
    reads, transactional writes and batched copy, cut-over; tests in both
    directions under a workload, on co-located and split clusters
  - Built: both keyspaces' hosts on a cluster-build data node with
    transactions; one move transaction per key (`MOVEOUT` refused once
    the key left); promote-before-command for reads and writes; the
    catalog plan (founding, switching, copying, paused), `MIGRATE`,
    `STATUS`, `ABORT`; per-node copier; cut-over retiring the source's
    groups; in-process tests both directions, abort/resume and under a
    concurrent increment workload; SCAN, KEYS, DBSIZE, RANDOMKEY and INFO
    reading both keyspaces mid-copy, source first; front ends without
    data running both hosts too (keyspace-named data-layer calls, a
    catalog check before each command, voter walk for transaction
    messages), tested serving an increment workload through a migration
    there and back; data nodes refuse unnamed calls while keys move and
    stale front ends' source reads and writes once moves start
  - _Requirements: 34.6, 35.3_

- [ ] 34. Phase 2 layer migration path tests
  - Requirement 24's paths extended, both directions: gateways with live
    subscribers, front ends with blocked clients and cross-shard scripts,
    data nodes during single-shard scripts and notifications, catalog
    replica moves; docker-chaos on Docker and rootless Podman
  - _Requirements: 26.2, 35.1, 35.2_

- [ ] 35. Phase 2 interoperability
  - Recorded transcripts extended with scripts, functions, pub/sub,
    notifications, ACL and cluster topology, replayed in CI
  - Real-cloud bundle adds a cluster-mode ElastiCache cache and MemoryDB
    with ACL users; cluster client suites, the same Lua and function
    libraries and pub/sub fan-out against both, compared; Clark's go each
    run
  - Built so far: the real-cloud half (cluster-mode ElastiCache cache,
    MemoryDB and cluster-mode reader users, redis-py's cluster-mode tests,
    `phase2_check.py` with `interop-library.lua`, compared in the run's
    report; run 48552291154 passed 2026-12-10). Its answers are recorded
    in `recs/aws/phase2/` and the client-suite job compares Kythira's with
    them (`phase2_compare.py`, `phase2-expected.txt`)
  - Spend deferred (Clark, December 1, 2026): billed by the hour while
    provisioned, so not scheduled until every other task in this phase
    is done and the run happens once. Each run still needs Clark's go
  - _Requirements: 26.3, 36.1, 36.2_

- [ ] 36. Phase 2 documentation
  - Scripting, pub/sub, notifications, ACL and cluster chapters; phase 2
    Kconfig defaults once each acceptance task merges
  - Built: the chapters came with tasks 23-33; this adds the phase 2
    index in doc/redis-gateway.md's introduction (option, how each is
    turned on, chapter) and redis-layers.md's "Phase 2 features across
    the layers" (which layer runs each part, Requirement 26.2). The
    Kconfig symbols already default to y. Remaining: revisit the
    defaults once tasks 34-35 (the acceptance tasks) merge
  - _Requirements: 26.1, 37.1, 37.4_

## Phase 3 — the rest of Redis

- [x] 37. Sorted sets
  - `zset` type (score/member chunks plus member index), every `Z*`
    command, blocking `BZPOPMIN`/`BZPOPMAX`/`BZMPOP` on key watches,
    shortest round-trip score printing, engine rows, format gate level
  - _Requirements: 38.1-38.4_
  - Progress (2026-12-31): the `zset` type in every store (memory,
    engine rows, multi-version shared chunks), snapshots, RDB types 3, 5,
    12 and 17, `DUMP`/`RESTORE`/import/export/copy/verify, Redis's own
    score printing (Grisu2, checked on 100,000 doubles), format level 8,
    and `ZADD` `ZINCRBY` `ZREM` `ZCARD` `ZCOUNT` `ZLEXCOUNT` `ZSCORE`
    `ZMSCORE` `ZRANK` `ZREVRANK` `ZRANGE` (+ legacy ranges)
    `ZREMRANGEBY*` `ZPOPMIN` `ZPOPMAX` `ZRANDMEMBER`; then `ZRANGESTORE`,
    `ZMPOP`, `ZSCAN`, `ZINTER`/`ZUNION`/`ZDIFF` (+ `STORE`),
    `ZINTERCARD`, sorted sets in `MULTI` and scripts, and the blocking
    `BZPOPMIN` `BZPOPMAX` `BZMPOP`, with redis-py's, go-redis's and
    ioredis's sorted-set tests in the client suites, and the differential
    generator's sorted-set shapes (generator version 3, recorded against
    Redis 7.2 and Valkey 8). The AWS recordings stay at version 2 until
    the next AWS interop run, which needs Clark's go.

- [x] 38. Geo
  - Geohash scores over zsets; reads on the serving node;
    `GEOSEARCHSTORE` computed by the front end and proposed as an explicit
    store (D12)
  - _Requirements: 39.1, 39.2_
  - Progress (2027-01-01): every geo command (`GEOADD`, `GEODIST`,
    `GEOHASH`, `GEOPOS`, `GEOSEARCH`, `GEOSEARCHSTORE`, `GEORADIUS*`),
    checked against Redis 7.4, in `MULTI` and (without distances) in
    scripts; the differential generator's geo shapes (version 4) and the
    client suites' geo tests (redis-py's 30, go-redis's 14).

- [x] 39. Streams
  - `stream` type, `XADD` IDs from command time, `XRANGE`, `XREVRANGE`,
    `XLEN`, `XDEL`, `XTRIM` (D13), `XSETID`, `XREAD` with `BLOCK`, `XINFO
    STREAM`
  - _Requirements: 40.1-40.3, 40.5-40.7_
  - Progress (2027-01-01): the `stream` type at format level 9 in every
    store, snapshot and `KYTHIRA.INSTALL`, and `XADD`, `XRANGE`,
    `XREVRANGE`, `XLEN`, `XDEL`, `XTRIM` and `XSETID` checked against
    Redis 7.4; approximate trims by runs of 128 entries (D13). Then
    `XREAD` (with `BLOCK`, parked as the blocking pops are) and `XINFO`,
    and streams in `MULTI` and scripts. Then RDB types 15, 19 and 21 in
    `DUMP`, `RESTORE`, imports, key copies and the verifier, byte for byte
    as every reference server writes them without LZF. Then the
    differential generator's stream shapes (version 5, recorded against
    Redis 7.2 and Valkey 8) and the client suites' stream tests (redis-py's
    12, go-redis's 14) at level 9; the tests that need consumer groups
    wait for task 40.

- [x] 40. Stream consumer groups
  - `XGROUP …`, `XREADGROUP`, `XACK`, `XPENDING`, `XCLAIM`, `XAUTOCLAIM`,
    `XINFO GROUPS|CONSUMERS`; PEL with command-time idle; blocking reads
  - _Requirements: 40.2, 40.4, 40.6_
  - Done (2027-01-01): groups at format level 10, held inside the stream
    value in every store, snapshot, `MULTI`, script, `DUMP`/`RESTORE` and
    RDB type (15, 19, 21; a Kythira `DUMP` restores unchanged on all nine
    reference servers), with deliveries and claims at the log entry's
    command time. `XREADGROUP BLOCK` parks as `XREAD` does and reads
    before it retries, so waiting consumers never wake each other. The
    differential generator's group shapes (version 6, the `idle` rule)
    and the client suites' group tests (redis-py's 18, go-redis's 13) at
    level 10; the rest skip themselves below Redis 8.2.

- [x] 41. Bitmaps, bitfields, HyperLogLog
  - Bit commands on strings; Redis's `HYLL` format byte for byte;
    `PFCOUNT` without write-back (D14); vectors from the reference
    server's test suite
  - _Requirements: 41.1-41.3_
  - Done (2027-01-01): the bit commands, `BITFIELD`/`BITFIELD_RO` and
    `PFADD`/`PFCOUNT`/`PFMERGE` at format level 11, in `MULTI` and
    scripts, with vectors recorded from Redis 7.4 (bit commands 4,200
    calls, HyperLogLog over 3,000, every reply and every sketch byte
    equal; Redis 7.4.12 refuses sparse runs past the last register, and
    so does this port). The differential generator's bit and HyperLogLog
    shapes (version 7, on their own key families) and the client suites'
    tests (redis-py's 17, go-redis's 11) at level 11; the rest skip
    themselves below Redis 8.2.

- [ ] 42. `LCS`, hash field expiry, `SORT`
  - `LCS`, `SUBSTR`; field deadlines and per-field sweep; `SORT`/`SORT_RO`
    with the cross-group rule (D15)
  - _Requirements: 42.1, 42.2_

- [x] 43. RDB codec, `DUMP`/`RESTORE`, `OBJECT`
  - `redis_rdb.hpp` for RDB 9-12 and the `DUMP` envelope; round trips
    against Redis 7.2 and Valkey 8 for every phase 1 type; computed
    `OBJECT ENCODING` (D16), `IDLETIME`/`FREQ`/`REFCOUNT`
  - `MIGRATE` to another Redis-protocol server by `DUMP` + `RESTORE`
  - Done: the value codec `redis_rdb.hpp` (#1088) on the file framing of
    `redis-migration-tooling` task 1 (#887), with Kythira's `DUMP`s
    restore-checked in Redis 7.2-8.4 and Valkey 7.2-9.0
    (`generate_rdb_goldens.py --restore-check`); `DUMP`, `RESTORE`,
    `MIGRATE` and `OBJECT REFCOUNT`/`IDLETIME`/`FREQ`/`HELP` in the
    gateway (`redis_dump_restore.hpp`, registry ids 200-202). `FREQ`
    answers Redis's no-LFU error until task 47; hashes with field
    expirations are refused until task 42
  - _Requirements: 44.1-44.3_

- [ ] 44. Multiple databases
  - Key spaces for dbs 1-15, catalog mapping, `SELECT`, `MOVE`, `COPY …
    DB`, `SWAPDB` as one catalog entry, per-db `FLUSHDB`, ACL and `INFO`
  - _Requirements: 43.1-43.4_

- [ ] 45. Server and client surface
  - `CONFIG` with the parameter table (mapped, emulated, inert), `CLIENT`
    subcommands with cluster-wide `LIST`/`KILL`/`PAUSE`, `MONITOR`, `WAIT`
    and `WAITAOF` (D18), `LATENCY`, `MEMORY`, full `INFO`, `ROLE`, `TIME`,
    `SHUTDOWN`, `FAILOVER`, `DEBUG` subset behind its switch (D19);
    `REPLICAOF`/`SYNC`/`PSYNC` stay unknown until the migration spec
  - _Requirements: 45.1, 45.2, 45.4-45.8, 47.2, 47.3_

- [ ] 46. Client-side caching
  - `CLIENT TRACKING` (default, `BCAST`, `OPTIN`, `OPTOUT`, `NOLOOP`,
    `REDIRECT`), RESP3 pushes and the RESP2 channel, flush on leader change
    (D17)
  - _Requirements: 45.3_

- [ ] 47. Memory policies
  - Per-group budgets, `noeviction` `-OOM` in `apply()`, LRU/LFU victim
    selection with follower `touch` reports, `evict` entries, deviations
    documented (D20)
  - _Requirements: 46.1-46.6_

- [ ] 48. Persistence commands
  - `SAVE`, `BGSAVE`, `LASTSAVE`, `BGREWRITEAOF` mapped to snapshots and
    compaction (D21)
  - _Requirements: 47.1_

- [ ] 49. JSON
  - `JSON.*` with JSONPath and legacy paths; copy-on-write tree; RDB
    value codec for RedisJSON values
  - _Requirements: 48.1, 48.5_

- [ ] 50. Probabilistic types
  - `BF.*`, `CF.*`, `CMS.*`, `TOPK.*`, `TDIGEST.*`, deterministic
  - _Requirements: 48.2, 48.5_

- [ ] 51. Vector sets
  - `V*` commands, seeded deterministic HNSW, scalar kernel without FMA
    contraction (D23)
  - _Requirements: 48.3, 48.5_

- [ ] 52. Time series
  - `TS.*`, labels, retention by command time, compaction rules,
    `TS.MRANGE` fan-out
  - _Requirements: 48.4, 48.5_

- [ ] 53. Query engine scoping spec
  - A separate spec for `FT.*` (secondary indexes across groups, full text,
    vector search over hashes and JSON, MemoryDB vector search interop)
  - _Requirements: 48.6_

- [ ] 54. Phase 3 layer migration path tests
  - Requirement 24's paths extended, both directions: gateways with
    tracking clients, front ends during `MONITOR`, `CLIENT PAUSE` and
    `SORT … STORE`, data nodes during consumer-group work, `noeviction`
    pressure, `SWAPDB` and `MOVE`;
    docker-chaos on Docker and rootless Podman
  - _Requirements: 49.1, 49.2_

- [ ] 55. Phase 3 interoperability
  - Differential suite and recorded ElastiCache/MemoryDB transcripts for
    every phase 3 command the engines support (ElastiCache Valkey JSON and
    Bloom included)
  - Real-cloud bundle: phase 3 commands in the client-suite comparison
    against ElastiCache and MemoryDB; Clark's go each run
  - Spend deferred (Clark, December 1, 2026): billed by the hour while
    provisioned, so not scheduled until every other task in this phase
    is done and the run happens once. Each run still needs Clark's go
  - _Requirements: 49.3, 49.4_

- [ ] 56. Phase 3 documentation
  - Command tables and difference rows D12-D23, `CONFIG` parameter table,
    memory policy guide, Kconfig defaults
  - _Requirements: 26.1, 37.4_
