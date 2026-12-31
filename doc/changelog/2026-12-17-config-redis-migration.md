- **`CONFIG_REDIS_MIGRATION`.** The migration tooling is now a build
  option, off by default until its path tests pass: without it
  `redis_gateway_node` answers `KYTHIRA.RDB`, `KYTHIRA.MIGRATE`,
  `REPLICAOF`/`SLAVEOF`, `SYNC`, `PSYNC` and `REPLCONF` as unknown
  commands, claims no migration job, refuses `KYTHIRA_REDIS_ROLES=
  migration`, and `kythira-redis-migrate` is not built. The CI
  configurations that test the tooling and the container image turn it
  on (`.kiro/specs/redis-migration-tooling/` task 11a).
