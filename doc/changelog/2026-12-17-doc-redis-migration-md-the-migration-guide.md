- **`doc/redis-migration.md`, the migration guide.** Which of the six
  paths to use, a cut-over runbook for each with its rollback and how
  long to keep the old side, how to stop writes on each kind of server,
  the ElastiCache and MemoryDB specifics (blocked commands, the
  notification parameter, S3 bucket policies, RDB versions, IAM auth)
  and deviations M1-M3 and M5 (`.kiro/specs/redis-migration-tooling/`
  task 11).
