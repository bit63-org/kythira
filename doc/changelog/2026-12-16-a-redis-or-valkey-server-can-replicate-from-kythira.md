- **A Redis or Valkey server can replicate from Kythira.** `REPLICAOF`
  a gateway that holds every group: `PSYNC` answers `+FULLRESYNC` and an
  RDB read at known per-group indexes, then streams every write applied
  after them as absolute commands (`SET ... PXAT`, `DEL`, `HSET`/`HDEL`,
  `RESTORE ... REPLACE ABSTTL`, one `MULTI`/`EXEC` per multi-effect
  entry). A dropped replica resumes with `+CONTINUE` from the offset
  checkpoints; `WAIT` counts replicas that acknowledged, and `INFO
  replication` and `ROLE` describe them. The effects come from a change
  feed on each typed store's apply that exists only while a replica
  streams (`KYTHIRA_REDIS_REPL_BACKLOG_BYTES` per group); the RDB
  version is `KYTHIRA_REDIS_REPL_RDB_VERSION` (11, or 10 for Redis
  7.0). Checked against a real Redis 7.0 replica
  (`.kiro/specs/redis-migration-tooling/` task 6).
