- **`KYTHIRA.MIGRATE VERIFY` checks a migration key by key.** A job
  compares the cluster with another Redis-protocol server (standalone or
  cluster mode): type, a SHA-256 digest of each value in canonical order,
  and deadlines within a tolerance; it reports missing, extra and
  differing keys by count and the first ones by name. `SAMPLE n` checks
  a random subset (`.kiro/specs/redis-migration-tooling/` task 8,
  Requirement 9).
