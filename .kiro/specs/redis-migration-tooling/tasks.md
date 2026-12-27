# Implementation Plan

## Status: 20/21 tasks complete (phase A: 15/16, phase B: 5/5)

Each task is one PR unless noted. Needs `redis-general-data-types`
phase 1 and its task 43 (RDB value codec, `DUMP`/`RESTORE`, `MIGRATE`).
Phase B also needs that spec's tasks 23 (catalog group) and 32 (slot
keyspace). Phase A comes first; nothing in it waits for phase B.

## Phase A — RDB files, replication, bulk copy

- [x] 1. Whole-file RDB codec
  - Header, opcodes, CRC64, LZF, version table; streaming reader and
    writer over file, object-store and socket sources/sinks; golden files
    from every reference version and from ElastiCache/MemoryDB backups;
    fuzz target
  - _Requirements: 2.1-2.4, 14.1_
  - Done: `redis_rdb_file.hpp` (with `redis_rdb_crc64.hpp`,
    `redis_rdb_lzf.hpp`); golden files from Redis 7.2-8.4 and Valkey
    7.2-9.0 with their `DUMP` listings, writer output load-checked in
    each; backups exported by ElastiCache (Redis OSS 7.1, Valkey 9.1) and
    MemoryDB (Redis OSS 7.1, Valkey 7.3) on 2026-11-18 (Clark's go, about
    $0.10, everything deleted); fuzz test.

- [x] 2. Key writer and job state
  - Batched per-group / transactional writes, conflicts, refusals report,
    checkpoints; job records and fenced leases in the catalog;
    `KYTHIRA.MIGRATE STATUS|PAUSE|RESUME|CANCEL`
  - _Requirements: 1.2-1.4, 11.3, 12.1-12.3_
  - Done: `redis_key_writer.hpp` (writer and front-end sink),
    `redis_load_exec.hpp` (`KYTHIRA.LOAD`, id 203), `redis_migration_job.hpp`
    (records, store interface, fenced leases, controls), `KYTHIRA.MIGRATE`
    (id 204); unit and gateway tests. Jobs use an in-memory store per
    front end until the catalog group (`redis-general-data-types` task 23)
    lands. Catalog backing built: `redis_migration_catalog_store.hpp`
    (records in the catalog's migration section with a per-job version,
    pruning of finished jobs, memory before the catalog exists); copies
    and verifications with credentials by reference move between front
    ends, file jobs stay on their node (`node` option), replication stays
    with the front end that ran `REPLICAOF`.

- [x] 3. RDB import
  - `KYTHIRA.RDB IMPORT` with `DB`, `PREFIX`, `ON-CONFLICT`, `DRYRUN`;
    expired keys skipped; tests from Redis/Valkey `dump.rdb` files
  - _Requirements: 3.1-3.5_
  - Done: `redis_rdb_import.hpp` (options, driver, resume by replay to
    the checkpoint), `KYTHIRA.RDB IMPORT` (id 205) with `STRICT` and
    `WAIT` as well, job workers on the front end (claimed from
    `run_maintenance`, handed back on stop), `KYTHIRA_REDIS_MIGRATION_DIR`.
    Tests import every reference and AWS backup file. Object-store sources
    wait for credentials by reference (task 8).

- [x] 4. RDB export
  - `KYTHIRA.RDB EXPORT` at one timestamp (snapshot build) or per-group
    indexes recorded in `AUX`; version choice; load tests in
    `redis-server` and Valkey; S3 policy docs for ElastiCache/MemoryDB
  - _Requirements: 4.1-4.3_
  - Done: `redis_rdb_export.hpp`, `KYTHIRA.RDB EXPORT` (versions 10, 11,
    12, 80) as a job; per-group indexes in `AUX` on every build (the
    snapshot build's single-timestamp read is a follow-up); written aside
    and renamed. `rdb_export_round_trip` reads each version back and
    re-imports it; on 2026-11-30 its exports loaded in Redis 7.2-8.4 and
    Valkey 7.2-9.0 (`--load-check`, every version each server reads). S3
    bucket policies in `doc/redis-gateway.md`.

- [x] 5. Inbound replication
  - `REPLICAOF`/`SLAVEOF`, `psync_client`, full sync through the key
    writer, command stream, `MULTI` blocks, offsets in the catalog and
    resume, read-only mode and paused sweeps, `INFO replication`, `ROLE`,
    `REPLICAOF NO ONE`; cluster-mode sources
  - _Requirements: 5.1-5.6_
  - Done: `redis_psync.hpp` (`redis_psync_client`, both snapshot
    framings, stream offsets, `REPLICAOF` parser, `INFO replication`),
    `REPLICAOF`/`SLAVEOF`/`ROLE` (ids 206-208) and the `replicate-in` job
    in the front end; unit tests against a scripted primary, gateway tests
    against a scripted primary and (`KYTHIRA_REDIS_SERVER`) a real one, and
    a cross-group `MULTI` as one transaction in the transaction suite. On
    2026-12-01 the real-server case passed against Redis 7.0, Redis 8.4
    and Valkey 9.0 (disk-less full sync, stream, partial resync after the
    primary dropped the link). Follow-ups: the offsets and the read-only
    flag live in the job store and the front end that ran `REPLICAOF`
    until the catalog backing of task 2 lands (then every gateway turns
    read-only and stops sweeping); credentials by reference (task 8);
    cluster-mode sources (one stream per primary).
  - 2026-12-27: a command the cluster kept answering "retry" was skipped
    and its write lost; the worker now drops the link and resumes before
    it. A retry whose earlier attempt committed late applied the command
    again (one `RPUSH` landed nine times after a partition healed);
    format level 6 adds stream fences, so each group applies a fenced
    command once (`redis_stream_fence.hpp`). Still unfenced: groups
    below level 6, groups with no replica on the worker's node, and
    `MULTI` blocks with transactions on. Follow-up (not built): apply the
    stream pipelined per group, since one command at a time through Raft
    falls behind a busy primary.

- [x] 6. Change feed and outbound replication
  - Effects ring on data leaders (rebuilt on leader change), zero cost
    without consumers; `feed_server` for `SYNC`/`PSYNC`, transaction
    blocks, offset checkpoints and resume (M1, M2); `WAIT` counts
    external replicas
  - _Requirements: 6.1-6.7_
  - Done: `redis_apply_tap.hpp` (a hook in the three typed stores'
    apply, stage and commit, reset on snapshot, split, merge and drop)
    and `redis_change_feed.hpp` (state-based effects per log index read
    before and after each entry, bounded ring, renderer to `SET PXAT`,
    `DEL`, `HSET`/`HDEL`, `RESTORE ... REPLACE ABSTTL` and `MULTI`/`EXEC`);
    `redis_feed_server.hpp` and `SYNC`/`PSYNC`/`REPLCONF`/`WAIT` (ids
    209-212) in the front end: full sync at per-group indexes in both
    framings, stream held until the disk-less replica's first `ACK`,
    offset checkpoints every 64 KiB and `+CONTINUE`, `GETACK`, `INFO
    replication` and `ROLE` as a primary; a tap exists only while a
    stream reads it. Unit tests, and gateway tests against a scripted
    replica and (`KYTHIRA_REDIS_SERVER`) a real one, in the memory and
    engine stores; on 2026-12-16 the real-server case passed against
    Redis 7.0 (full sync at RDB 10, stream, `WAIT`, partial resync after
    the replica dropped the link). Deviations and follow-ups: the feed
    is every replica's (not only leaders'), so the serving gateway needs
    a replica of every group; a transaction spanning groups arrives as
    one `MULTI`/`EXEC` per group, not one block; checkpoints live in the
    serving front end's memory (a restart means a full sync); the RESP
    parser now takes a bare-LF inline line, a replica's keepalive.

- [x] 7. Bulk copy
  - `KYTHIRA.MIGRATE FROM|TO`, `SCAN`+`DUMP`/`RESTORE`, cluster-mode
    discovery, type-specific fallback with temp-name rename, keyspace
    notification catch-up or second pass (M5), rate limits
  - _Requirements: 7.1-7.5_
  - Done: `redis_bulk_copy.hpp` (option parser, pipelined client, key
    slots and `CLUSTER SLOTS`, redirects, notification flags, fallback
    reads and writes, temporary names, pacer), the `copy-in` job
    (`FROM`: notification catch-up or second walk) and the `copy-out`
    job (`TO`: `RESTORE` by slot, payload stepped down to RDB 10/9,
    type-by-type writes renamed into place, always a second walk since
    Kythira publishes no keyspace notifications); unit tests, and gateway
    tests against another Kythira cluster and (`KYTHIRA_REDIS_SERVER`) a
    real server and a three-primary Redis Cluster in both directions. On
    2026-12-01 those passed against Redis 7.0, Redis 8.4 and Valkey 9.0.
    The `FROM` fallback needs no temporary name: the key writer installs
    each value in one write. Sorted sets and streams wait for Kythira to
    hold them. Follow-ups: credentials by reference (task 8) so a copy
    resumes on any front end.

- [x] 8. Stand-alone tool, migration role, verification, credentials
  - `kythira-redis-migrate import|export|copy|verify` with local
    checkpoints; `migration` role and identity; job hand-over between
    workers; `KYTHIRA.MIGRATE VERIFY`; credentials by reference, TLS and
    IAM tokens
  - Peer detection (Redis, Valkey, ElastiCache, MemoryDB, Kythira) and
    Kythira self-identification in every handshake
  - _Requirements: 1.5, 8.1-8.5, 9.1-9.3, 10.1-10.3_
  - In progress 2026-12-16: `KYTHIRA.MIGRATE VERIFY` built
    (`redis_verify.hpp`, job kind `verify`; Requirements 9.1-9.2),
    gateway tests against another Kythira cluster and (`KYTHIRA_REDIS_SERVER`)
    a real server and a three-primary Redis Cluster. Credentials by
    reference built (`redis_endpoint_credentials.hpp`): `PASSWORD-FILE`,
    `PASSWORD-ENV` (`KYTHIRA_MIGRATE_*` only), `redis://`/`rediss://`
    endpoints, `INSECURE` (Requirements 10.2-10.3; catalog secrets wait
    for the catalog-backed job store). Peer detection built
    (`redis_peer.hpp`: copies and verifications record `peer`, pick the
    payload version, introduce themselves with `CLIENT SETINFO`; the
    inbound replication handshake does not yet). IAM tokens built
    (`redis_iam_auth.hpp`, checked against Kythira's SigV4 verifier; a
    real ElastiCache/MemoryDB login waits for task 10's cloud run). Bulk
    copies take `VERIFY` (9.3; file jobs and replication are verified
    with a separate `VERIFY` against the endpoint). Job hand-over
    between front ends works now that job records are in the catalog
    (task 2). Stand-alone `kythira-redis-migrate` built
    (`redis_migrate_tool.hpp`, `services/redis/cmd/redis_migrate/`):
    copy and RDB import over RESP, cluster sides, checkpoint file,
    type-by-type fallback. `migration` role built (2026-12-17):
    `KYTHIRA_REDIS_ROLES=migration` alone, workers only, data over
    `KYTHIRA.DATA`, `roles=migration` identities accepted for the
    data-layer API and refused for `KYTHIRA.CALL`; a drain in the layer
    membership group hands a node's jobs back (Requirements 8.2-8.3).
    Done 2026-12-17: the tool's `export` (every database and the
    function libraries into an RDB file of a chosen version, payloads
    re-encoded where the version needs it) and `verify` (the
    `redis_verify.hpp` comparison between any two RESP endpoints, exit
    status 4 on differences); copies and imports carry function
    libraries; `REPLICAOF` sends `CLIENT SETINFO` and records the
    primary's `INFO server` as the job's `peer`. Checked by hand against
    Redis 7.0 (export, load into `redis-server`, import, verify with
    planted differences). Follow-up: secrets kept in the catalog under
    the KMS provider (Requirement 10.2's third form; file and
    environment references meet it today).

- [ ] 9. Migration path tests
  - The six container tests with every type, several databases,
    deadlines and functions, under writes where live; round trips;
    interruption tests per path; job moves between a front end and a
    `migration` node both ways; Kythira layer split and merge during an
    inbound and an outbound replication; Docker and rootless Podman
  - _Requirements: 13.1-13.5_
  - Functions on every path need task 11b first; the layer move and
    split/merge cases need task 11d (built 2026-12-23, below).
  - Still open: Requirement 13.3's worker and data-leader kills run on
    the RDB import and the copy in only; the other four paths have their
    connection cut, not their worker or a leader killed.
  - Built 2026-12-17:
    `services/redis/docker/migration-paths/` and
    `migration_paths_test.cpp` cover the six paths against Redis 7.2 and
    Valkey 8 under writes where live, several databases and deadlines,
    round trips by each kind of path (hashes and sets compared by
    content, D2), a cut connection per live path, and a worker plus a
    data node killed mid-job. Runs in the Redis module's container job
    (Docker and rootless Podman legs). The scenario runs under
    `snapshot` isolation, the strictest mode. It first ran under
    `read_committed`, because every snapshot read barrier copied the
    whole group state, which stalled copies once groups held a few
    megabytes. That was fixed in Raft (the read barrier no longer copies
    state, 2026-12-19), and the scenario went back to `snapshot`. Running
    it there found that `VERIFY` compared remaining times read up to a
    page apart (slower snapshot reads made the gap more than 1 s); it now
    compares deadlines from the moment each side was read.

- [x] 10. Interoperability with real ElastiCache and MemoryDB
  - CI: checked-in backup files imported and verified
  - Real-cloud bundle (dispatch-only, Clark's go each run): backups via S3
    into Kythira; Kythira exports restored into new caches; bulk copy
    both ways under writes with IAM auth; verification; cost report;
    cleanup on failure too
  - Spend deferred (Clark, December 1, 2026): billed by the hour while
    provisioned, so not scheduled until every other task in this spec
    is done and the run happens once. Each run still needs Clark's go
  - _Requirements: 14.1, 14.2_
  - Done 2026-12-17: `managed_service_backups_import_and_verify` imports
    the four checked-in backups and checks every key of their seeds;
    `services/redis/migration-interop/` + `redis-migration-interop.yml`
    are the bundle (ElastiCache Redis OSS 7.1 and MemoryDB Valkey;
    IAM-user tokens made per copy by the workflow side, since the runner
    holds no credentials). Its first run waits for Clark's go and for
    the role's policy to be applied again (`provision-role.sh`).

- [x] 11. Phase A documentation
  - `doc/redis-migration.md`: paths, runbooks with rollback, ElastiCache
    and MemoryDB specifics, deviations M1-M3 and M5
  - _Requirements: 11.1, 11.2, 16.2_
  - Done 2026-12-17. Gaps it states: no `CONFIG_REDIS_MIGRATION` switch
    yet (Requirement 16.1), the gateway's import and copy jobs leave
    function libraries (the tool carries them), and Kythira has no
    `CLIENT PAUSE`, so the runbooks stop writes on Kythira through the
    ACL. Cluster membership is described as not built (phase B).

## Phase A gaps — found while finishing tasks 8-11

Lettered so phase B keeps its numbers. Each is one PR.

- [x] 11a. `CONFIG_REDIS_MIGRATION` build switch
  - Kconfig entry under the Redis module, default `n`; the gateway
    leaves the migration commands (`KYTHIRA.RDB`, `KYTHIRA.LOAD`,
    `KYTHIRA.MIGRATE`, `REPLICAOF`/`SLAVEOF`, `SYNC`/`PSYNC`, the
    `migration` role) out of the registry and the binary when it is
    off; `kythira-redis-migrate` builds only when it is on
  - Every CI configuration that runs migration tests turns it on; a
    build with it off answers those commands as unknown (unit test)
  - Default flips to `y` in the PR that ticks task 9 (Requirement
    16.1's "until its acceptance tasks merge")
  - _Requirements: 16.1_
  - Done 2026-12-17: `services/redis/Kconfig` `REDIS_MIGRATION` (default
    `n`); `redis_gateway_config::_migration` (on for library users and
    tests, off in `redis_gateway_node` unless built with it) gates the
    commands and job claiming; `KYTHIRA_REDIS_ROLES=migration` refused
    without it; `kythira-redis-migrate` built only with it. On in
    `ci_full`, `ci_dynamodb` and `nightly` defconfigs and in
    `redis_gateway_node_snapshot`. `ROLE`, `WAIT`, `DUMP`/`RESTORE`/
    `MIGRATE` are the server surface and answer either way.

- [x] 11b. Gateway jobs carry function libraries
  - RDB import applies `FUNCTION2` records instead of counting them as
    skipped; RDB export writes them; copy in and copy out move them
    with `FUNCTION DUMP`/`RESTORE`, falling back to `FUNCTION LOAD
    REPLACE` of `FUNCTION LIST WITHCODE` (as the tool does);
    replication in applies the RDB's libraries and streamed `FUNCTION`
    commands; replication out sends them in the RDB and the stream
  - Needs a session-less library write in the front end (today
    `FUNCTION LOAD` only runs from a client session), audited like the
    client path; a job whose source has libraries and whose target
    refuses them reports `functions-refused`, never silently drops them
  - Integration tests per path; drop the gap from the guide
  - _Requirements: 1.2, 2.1, 13.2_
  - Done 2026-12-17. The front end already had a session per job, so
    libraries load through `FUNCTION LOAD REPLACE` as the job's operator
    (`job_load_library`); no session-less path was needed. RDB import
    and a replica's full sync load `FUNCTION2` records; RDB export and
    a Redis replica's sync write the catalog's libraries first; copy in
    reads `FUNCTION LIST WITHCODE` from the source (`FUNCTION DUMP`
    payloads differ between servers) and copy out loads every target
    primary. Counts `functions-loaded`, `functions-written`,
    `functions-refused`; a refused library is a refusal line. Streamed
    `FUNCTION` commands from a Redis primary apply like any command. Left
    as a documented limit: a library changed on Kythira after a Redis
    replica synced reaches it only at its next full sync (libraries are
    catalog state, not in a group's change feed). Tests: import unit
    test, `rdb_files_carry_function_libraries` (Lua builds); the
    container paths get functions in 11d.

- [x] 11c. `CLIENT PAUSE` and `CLIENT UNPAUSE` in Kythira
  - `CLIENT PAUSE <ms> [WRITE|ALL]` across the whole Kythira cluster:
    the pause is a replicated record (deadline, mode) every front end
    honours, so a client on any gateway is held; `WRITE` mode holds
    writes and `EVAL`/`FCALL` that may write, and lets reads, `PING`
    and replication through, as Redis 7 does; `UNPAUSE` lifts it early
  - Paused clients are held, not refused; the pause ends at its
    deadline even if the gateway that set it dies
  - Runbooks in `doc/redis-migration.md` use it in place of the ACL
    step; differential harness shape added
  - _Requirements: 11.1_
  - Done 2026-12-17. The pause is the catalog setting `client-pause`
    (`<until unix ms> WRITE|ALL`, `redis_client_pause.hpp`); the writer
    waits for every gateway to refresh, so `OK` means every gateway holds.
    A held command goes back to the head of its connection's queue and a
    strand timer looks again every 50 ms (or at the deadline): no worker
    thread waits. A second pause keeps the later deadline and the
    stricter mode, as Redis does. Internal sessions (migration jobs,
    gateway peers) and `CLIENT`/`AUTH`/`HELLO`/`QUIT`/`RESET`/`SYNC`/
    `PSYNC`/`REPLCONF` are never held; in `MULTI` only `EXEC` waits.
    Deviation: no differential shape. A new shape changes every seeded
    stream, and `recs/aws/` can only be re-recorded by the real-cloud
    bundle; `CLIENT` stays excluded there, and
    `redis_client_pause_unit_test` plus the catalog test's
    `client_pause_holds_clients_on_every_gateway` (four gateways, one
    without a catalog replica) cover it instead.

- [x] 11d. Remaining migration path test cases
  - Add to `migration_paths_test` (container): a job moving between a
    front end and a `migration` node both ways mid-copy; a Kythira
    layer split and a merge during an inbound and during an outbound
    replication; function libraries on all six paths (after 11b);
    `CLIENT PAUSE` cut-over in the bulk-copy cases (after 11c)
  - Run once under rootless Podman as well as Docker
  - _Requirements: 13.3-13.5_
  - Built 2026-12-23 in `migration_paths_test.cpp`: every dataset carries
    a `no-writes` library, checked callable at the end of all six paths
    (with `functions-loaded` on the import and both copies); the copies'
    catch-up and verification run under `CLIENT PAUSE WRITE` on the
    source, Kythira's sent to kv2 while the writer is on kv1, with
    `DBSIZE` unchanged through it; `a_running_copy_moves_to_a_migration_node_and_back`
    drains kv2, kv3 and then kv1 in the layer membership group (one
    voter, kv1) so the copy moves to km4, then serves kv3 and drains km4
    so it comes back, from its checkpoint; and
    `layers_split_and_merge_under_replication_both_ways` runs Redis ->
    Kythira -> Valkey with the writer on Redis while kv3's replicas are
    evacuated to kv5, kv3 comes back without data, and kv3 rejoins and
    takes them back, checking a fresh write reaches Valkey after each
    step and verifying both links at the end.
  - Passed on both CI legs 2026-12-27, after the Raft fix (#1278) for the
    stall it found first: once kv3 ran without data, the data groups'
    leader kept sending AppendEntries and InstallSnapshot to the removed
    node 3, and inbound replication slowed to about one command a second.
  - The h:*/l:* divergence seen once on podman (2026-12-26) was the
    inbound link lagging, not lost writes: looped locally, the case
    failed 3 of 20 runs, every time lagging; once with Kythira 600 KB
    (about 5,000 writer rounds) behind Redis when VERIFY ran and the
    keys the writer adds missing. Kythira applies the stream one command
    at a time through Raft, so minutes of writes plus the evacuations'
    elections leave it behind, and VERIFY's 60 s settle was too short.
    The case now waits for Kythira's offset to reach Redis's and for
    Valkey's to hold still before verifying. Follow-up (not built):
    pipeline inbound commands per group so a busy primary's replica
    keeps up.

- [x] 11e. Credentials kept in the catalog under KMS
  - `KYTHIRA.MIGRATE SECRET SET|DEL|LIST <name>`: the secret is sealed
    with the cluster's KMS provider and stored in the catalog's
    migration section; jobs and the `migration` role refer to it as
    `SECRET <name>`; the plain value never reaches `MONITOR`,
    `SLOWLOG`, logs or the audit stream (the `SET` argument is redacted
    the way `AUTH` is)
  - Key rotation re-seals; a job whose secret is deleted fails with a
    clear reason; tests with the in-process KMS provider
  - _Requirements: 10.2 (third form)_
  - Done 2026-12-17. `redis_migration_secrets.hpp`: AES-256-GCM under a
    fresh data key per seal, the data key wrapped by the KMS provider
    with context `kythira:purpose=redis-migration-secret`,
    `kythira:secret=<name>` (the name is also the cipher's additional
    data, so a record copied to another name does not open); stored as
    text under `secret:<name>` in the migration section (the job store
    skips entries it cannot decode, and job ids never take that form).
    `KYTHIRA.MIGRATE SECRET SET|DEL|LIST|ROTATE`; endpoint option
    `SECRET <name>`, kept in the job's credentials reference and opened
    by `resolve_migration_password` on whichever worker runs the job.
    Provider: `KYTHIRA_REDIS_MIGRATION_KMS*` (the Raft log's settings,
    renamed), else the Raft log's own. There is no `MONITOR` in Kythira;
    the command trace now redacts `KYTHIRA.MIGRATE` past its first two
    arguments, `SLOWLOG` already shows no non-key argument, and the audit
    line names the secret, never the value. Tests:
    `redis_migration_secrets_unit_test` (local provider: seal, open,
    another name or passphrase or a changed byte refused, re-seal),
    `redis_endpoint_credentials_unit_test`, and `redis_catalog_test`
    `migration_secrets_are_sealed_in_the_catalog` (sealed on node 1,
    listed on the node without a catalog replica, a verify job started
    on node 2 opens it, `ROTATE`, a paused job fails on resume after
    `DEL`, a new job is refused).

## Phase B — joining a Redis Cluster as a member

- [x] 12. Cluster bus codec
  - Header and every message type, ping extensions of the pinned
    versions, captured-traffic golden tests per pinned version, version
    refusal
  - _Requirements: 15.1, 15.7, 15.9_
  - Done: `redis_cluster_bus.hpp` (header, every message type, Valkey's
    light header, extensions 0-3 everywhere and 4-7 by dialect, unknown
    types and extensions kept, every length checked before the frame is
    trusted, a stream reader with a frame limit) and the version table
    (`redis_bus_dialect_for`: pinned minors only, managed services sent to
    phase A). `golden/cluster_bus/capture_cluster_bus.py` records the bus
    of a six-node cluster of each pinned version through a sidecar proxy
    (creation, pub/sub, manual failover, a primary shut down, `FORGET`, a
    stale primary's return); on 2026-12-19 every frame of Redis 7.2-8.4
    and Valkey 7.2-9.0 decoded and re-encoded to the same bytes. Observed,
    not documented: an extension's header is length first, then type;
    nodes set the extensions flag on every ping, with or without
    extensions; Valkey 8.0+ pub/sub goes light between Valkey nodes; Valkey
    9 sends ids 4-7 only when the client addresses are configured. Unit and
    fuzz tests. `MODULE` is not captured (it needs a module); `UPDATE`
    appeared for Redis 8.x and Valkey 8.0.

- [x] 13. Members: join, gossip, failure detection, votes, leave
  - `KYTHIRA.CLUSTER JOIN|LEAVE`, member records and leases, gossip
    timers, address takeover by another gateway, `FAIL` handling, vote
    state in the catalog (M4)
  - _Requirements: 15.1-15.3, 15.6, 15.8_
  - In progress 2026-12-19: the member's protocol engine
    (`redis_cluster_member.hpp`: node table, handshakes by `MEET` and
    gossip, pings with gossip and the `kythira-<n>` names, `PFAIL`/`FAIL`
    by failure reports and its clearing rules, slots by config epoch and
    `UPDATE`, epoch collisions, votes with a guard for the catalog record,
    `FORGET`) and its bus service (`redis_cluster_member_service.hpp`: the
    listener, one outbound link per node, the 100 ms tick). Unit tests,
    and a live test (`KYTHIRA_REDIS_SERVER`) where a member joins a
    six-node cluster, takes a slot by its pings alone and votes in a manual
    and an automatic failover; on 2026-12-19 it passed against Redis 7.0,
    7.2 and 8.4 and Valkey 8.1 and 9.0.
  - 13b (2026-12-19): `KYTHIRA.CLUSTER JOIN <seed> [MEMBERS n]` (every
    node's `INFO server` checked against the pinned table, one dialect for
    the cluster, `cluster-node-timeout` read from the seed), `LEAVE`
    (refused while a member owns slots; `CLUSTER FORGET` on every node)
    and `MEMBERS`. A member is a migration job of kind `cluster-member`
    whose record holds its identity and state
    (`redis_cluster_member_record.hpp`: epochs, last vote, slots, peers);
    any gateway with `KYTHIRA_REDIS_CLUSTER_BUS_PORT` runs members
    (`CONFIG_REDIS_CLUSTER_MEMBER`, off by default, on in `ci_full` and
    `nightly`). The lease is a third of the node timeout; the record is
    written off the bus thread, and a holder that has not renewed for two
    thirds of the lease stops its bus first, so two gateways never speak
    for one node id. A gateway that claims an expired lease restores the
    member and pings its peers from its own ports; Redis and Valkey move a
    known node to the address its `PING` comes from (checked live). Votes
    are recorded in the job before the `ACK` (a vote not recorded within a
    second is refused). `redis_catalog_test`
    `cluster_members_join_move_between_gateways_and_leave` (with
    `KYTHIRA_REDIS_SERVER`): two members join a six-node cluster from one
    gateway, that gateway is cut off from the catalog, and the members are
    running on two other gateways about 4.2 s later (node timeout 6 s, no
    node marks them `FAIL`); passed against Redis 7.2 and 8.4 and Valkey
    8.1 and 9.0 on 2026-12-19.
  - 13c (2026-12-19): a gateway running a member is that member to its
    clients (`redis_cluster_member_view.hpp`): each member's worker
    publishes an immutable view of the engine every tick, and `CLUSTER
    NODES|SLOTS|SHARDS|INFO|MYID|MYSHARDID` answer from the view of the
    member with the smallest node id (Redis 7.0+ shapes: hostname
    metadata in `SLOTS`, `health` in `SHARDS`); `INFO cluster` says
    `cluster_enabled:1`. A key whose slot a Kythira member owns is served
    (any gateway serves any member's slots), a slot a Redis node owns is
    `-MOVED` to it, an unowned one `-CLUSTERDOWN Hash slot not served`, and
    keys across slots `-CROSSSLOT`; inside `MULTI` the error fails the
    transaction (`EXECABORT`). The topology-changing subcommands stay
    refused (`KYTHIRA.CLUSTER` drives the member). The catalog test checks
    the view against the Redis nodes' own `-MOVED` answers.

- [x] 14. Slot import and export
  - `KYTHIRA.CLUSTER IMPORT|EXPORT` with `MIGRATING`/`IMPORTING`,
    `MIGRATE` driven from Kythira, `RESTORE-ASKING`, `SETSLOT NODE`,
    epochs, per-slot checkpoints and rate limits
  - _Requirements: 15.4, 15.5_
  - 14a (2026-12-19): `KYTHIRA.CLUSTER IMPORT <slots> [TO <node id>]
    [BATCH n] [RATE keys/s] [AUTH-USER u] [AUTH-PASSWORD-ENV name |
    AUTH-PASSWORD-FILE file]` adds slots to the member's record; the lease
    holder imports them one at a time on a thread of the member's worker:
    the member marks the slot importing (clients sent by `-ASK` are
    served, `CLUSTER NODES` shows `[slot-<-id]`), `SETSLOT MIGRATING` on
    the owner, `GETKEYSINSLOT` + `MIGRATE ... REPLACE` sent to the owner
    toward the member's address as the owner knows it (the owner pushes
    `RESTORE-ASKING`, registry id 214, stored like `RESTORE`), then the
    member claims the slot under a new config epoch and `SETSLOT NODE`
    goes to the owner and every other node. The record keeps what is
    left (`import`), so a new holder resumes; a slot nobody owns is
    claimed outright; the password is named by reference (inline is
    refused: another gateway must be able to read it). `redis_catalog_test`
    `cluster_member_imports_slots` (now `cluster_member_imports_and_exports_slots`) moved a 120-key slot and a freed one
    from Redis 7.2 and 8.4 and Valkey 8.1 and 9.0 on 2026-12-19: every
    node then sends the slot to the member, the keys read back through
    Kythira and the cluster is ok.
  - 14b (2026-12-19): `KYTHIRA.CLUSTER EXPORT <slots> TO <node id>
    [BATCH n] [RATE keys/s]` gives a member's slots to a Redis primary
    (a Kythira member as target is refused), one slot at a time on the
    same worker thread: `SETSLOT IMPORTING <member>` on the target, then
    the gateway routes the slot as Redis does during a move (a command
    whose keys all still exist here is served, none `-ASK` to the target,
    mixed or in-flight keys `-TRYAGAIN`); batches of keys are marked in
    flight, `DUMP` + `PTTL` read them, `RESTORE-ASKING ... REPLACE` writes
    them to the target and a `DEL` under `WATCH`/`MULTI` (snapshot build;
    plain `DEL` otherwise, deviation M6) removes them; `SETSLOT NODE`
    on the target, the member releases the slot, then `SETSLOT NODE`
    to the other nodes. The record keeps what is left (`export`).
    `redis_catalog_test` `cluster_member_imports_and_exports_slots` moved
    the 121-key slot and the empty one back to their Redis owner on Redis
    7.2 and 8.4 and Valkey 8.1 and 9.0 on 2026-12-19: the owner holds
    every key, the gateway sends `-MOVED`, the cluster is ok and the
    member can `LEAVE`.

- [x] 15. Cluster membership tests
  - Against each pinned Redis and Valkey version: join, import every slot
    under cluster-client workloads, export back, leave; gateway kills
    during moves and gossip; Redis failover while members vote; Kythira
    layer split/merge while members own slots; Docker and rootless Podman
  - _Requirements: 15.10_
  - 15a (2026-12-19): moving every slot one at a time took over an
    hour, so `IMPORT` and `EXPORT` take `STEP n` (1-1024 slots of one
    Redis node per step, every `SETSLOT` round pipelined, one config
    epoch), node connections keep a deadline per exchange, and an export
    walks the ordered keyspace once per step (not once per slot) and
    batches keys across the step's slots. Found on the way: a Redis
    primary emptied by an import made itself a replica of the member
    (NOAUTH loops, and EXPORT then had no primary to go to); an import now
    sets `cluster-allow-replica-migration no` on every node and never
    empties a primary into a member that owns nothing (design "Slot
    moves"). `redis_catalog_test` `cluster_member_moves_every_slot_in_steps`
    moved all 16384 slots with 400 keys in and back with `STEP 512` on
    Redis 7.2 and 8.4 (import 3-5 s) and Valkey 8.1 and 9.0 (49-67 s:
    Valkey waits for replicas on each `SETSLOT`) on 2026-12-19.
  - 15b (2026-12-19): container scenario
    `services/redis/tests/docker/cluster_member_chaos_test.cpp` (target
    `docker-cluster-member-tests`, compose
    `services/redis/docker/cluster-member-compose.yml`): per pinned
    version (Redis 7.2, 7.4, 8.0, 8.2, 8.4; Valkey 7.2, 8.0, 8.1, 9.0, by
    digest) six Redis nodes, three Kythira data nodes and three
    gateway/front-end nodes that hold the member. go-redis and redis-py
    cluster clients count 1000 keys each throughout. The member joins,
    imports one primary's range a slot at a time with the holding gateway
    killed mid-import, votes in a Redis failover (the record's
    `last-vote-epoch` moves), survives a holder kill during gossip,
    imports the rest with `STEP 256`, exports thirds back (one with a
    holder kill) and leaves; no write is lost or doubled and clients see
    no error outside the kill windows. Gateway nodes run in the
    `redis_gateway_node_snapshot` image, which now carries
    `CONFIG_REDIS_CLUSTER_MEMBER`. Bugs it found, fixed here: `JOIN` with
    `PASSWORD-ENV` kept the password only in the first gateway's memory
    (a takeover had no credentials); a takeover claimed slots its fresh
    view gave nobody (taking them from their owner without their keys);
    a takeover's record could trail slots the dead holder had claimed
    (the cluster gives them to the member, the new holder now takes them
    back); a replica still followed the member when it had not yet seen
    the member's earlier slots (the emptying step now waits for every
    replica of the source); an export by an operator on a node without an
    ACL found no identity; a retried step's error stayed in the record;
    a key in an export batch was answered `-TRYAGAIN` for as long as the
    batch took, which redis-py gives up on after 16 quick retries ("TTL
    exhausted"), so such a command now waits for its batch (up to 2 s),
    as a Redis client waits out `MIGRATE`, and is then sent on with
    `-ASK`; a gateway that did not hold the member (a killed holder back
    up, still reached by clients connected before the kill) served
    cluster clients as a plain node, so their writes landed in Kythira
    for slots Redis owned (967 of redis-py's 1000 counters short in one
    run): such a gateway now answers every keyed command `-MOVED` to the
    holder's address from the catalog (`-TRYAGAIN` while no holder can
    be named), and the scenario checks Kythira holds no key once
    everything is exported; a member renewed its lease once a second
    against a 2 s lease (node timeout 6 s) with the fence at 1.33 s, so
    one slow catalog write stopped a healthy member mid-import: it now
    renews four times a lease; a write let through just before its key's
    batch was marked could apply after the batch's `DEL` (even under
    `WATCH`, since it came after `EXEC`), leaving a key in Kythira for a
    slot Redis owned: commands on an exporting slot now hold their keys
    until they have run, and a batch waits for them; commands let through
    before a step marked its slots are counted per slot and the step
    waits for them before its first walk; and the routing read the
    member's view before checking for an export, so a command that
    arrived just as a step finished found no export but the older view,
    and was served for a slot Redis now owned (one key per run): the view
    is now read after the export check; and a member whose gateway
    announced no IP recorded its address as `?`, so every gateway not
    holding it could only answer `-TRYAGAIN`: the member now records
    the IP its host reaches the cluster from. The workloads count
    resends below the client (both clients resend a write whose
    connection broke), so a counter may reach its sends but not exceed
    them. redis-py 8.0.1 cannot follow `-ASK` to a primary owning no
    slots (it is missing from `CLUSTER SLOTS`, so the client fails with
    `AttributeError`); the export targets here are such primaries, as in
    any resharding into an empty Redis node, and the workload counts
    that error apart. Passed locally on Redis 7.2 and Valkey 9.0.
  - 15c (2026-12-19): the scenario splits the gateway holding the member
    into a gateway alone over the other two front ends while the member
    owns every slot (the member moves to another front end, the split
    gateway sends cluster clients there with `-MOVED`), then merges it
    back. Member slots are ordinary Kythira keyspace (Requirement 15.2),
    so data-layer moves are the layer-paths scenario's (redis-general-
    data-types task 20). It found that a gateway taking over mid-export
    served the export step's keys the previous holder had already moved
    to the Redis node, creating fresh copies in Kythira (one redis-py
    counter short, the key stranded): a takeover now sends a missing
    key of the step the export resumes with on with `-ASK` until that
    step runs. The Redis Module container job runs the scenario under
    Docker and rootless Podman. Passed locally (Docker) on Redis 7.2 and
    Valkey 9.0.

- [x] 16. Phase B documentation and defaults
  - Membership guide with the version table and its upgrade rule;
    `CONFIG_REDIS_CLUSTER_MEMBER` default once task 15 merges
  - _Requirements: 15.7, 16.1, 16.2_
  - Done: `doc/redis-cluster-membership.md` (when membership applies, the
    pinned versions and the upgrade rule, configuration, the join /
    import / export / leave runbook, failures, deviations M4 and M6,
    licence position), linked from `doc/redis-gateway.md`. It is its own
    file rather than a section of `doc/redis-migration.md` because that
    file comes with phase A's open stack (task 11); that guide should
    link here once both are on main. `CONFIG_REDIS_CLUSTER_MEMBER` now
    defaults to `y` (no gateway runs a member until
    `KYTHIRA_REDIS_CLUSTER_BUS_PORT` is set). Writing the guide found a
    bug: a slot an import or export refused stayed refused for as long
    as its holder ran, so asking for it again after fixing the cause was
    silently dropped; the refusal is now forgotten once the slot is out
    of the record.
