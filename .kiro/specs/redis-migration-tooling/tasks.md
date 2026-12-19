# Implementation Plan

## Status: 14/20 tasks complete (phase A: 14/15, phase B: 0/5)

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
    split/merge cases need task 11d.
  - Built 2026-12-17 (open until 11b and 11d add the rest):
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

- [ ] 11d. Remaining migration path test cases
  - Add to `migration_paths_test` (container): a job moving between a
    front end and a `migration` node both ways mid-copy; a Kythira
    layer split and a merge during an inbound and during an outbound
    replication; function libraries on all six paths (after 11b);
    `CLIENT PAUSE` cut-over in the bulk-copy cases (after 11c)
  - Run once under rootless Podman as well as Docker
  - _Requirements: 13.3-13.5_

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

- [ ] 12. Cluster bus codec
  - Header and every message type, ping extensions of the pinned
    versions, captured-traffic golden tests per pinned version, version
    refusal
  - _Requirements: 15.1, 15.7, 15.9_

- [ ] 13. Members: join, gossip, failure detection, votes, leave
  - `KYTHIRA.CLUSTER JOIN|LEAVE`, member records and leases, gossip
    timers, address takeover by another gateway, `FAIL` handling, vote
    state in the catalog (M4)
  - _Requirements: 15.1-15.3, 15.6, 15.8_

- [ ] 14. Slot import and export
  - `KYTHIRA.CLUSTER IMPORT|EXPORT` with `MIGRATING`/`IMPORTING`,
    `MIGRATE` driven from Kythira, `RESTORE-ASKING`, `SETSLOT NODE`,
    epochs, per-slot checkpoints and rate limits
  - _Requirements: 15.4, 15.5_

- [ ] 15. Cluster membership tests
  - Against each pinned Redis and Valkey version: join, import every slot
    under cluster-client workloads, export back, leave; gateway kills
    during moves and gossip; Redis failover while members vote; Kythira
    layer split/merge while members own slots; Docker and rootless Podman
  - _Requirements: 15.10_

- [ ] 16. Phase B documentation and defaults
  - Membership guide with the version table and its upgrade rule;
    `CONFIG_REDIS_CLUSTER_MEMBER` default once task 15 merges
  - _Requirements: 15.7, 16.1, 16.2_
