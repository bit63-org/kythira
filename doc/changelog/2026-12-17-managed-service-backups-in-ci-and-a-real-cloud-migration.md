- **Managed-service backups in CI, and a real-cloud migration bundle.**
  An integration case imports the checked-in ElastiCache and MemoryDB
  backups and checks every key against the seed they were taken from.
  `redis-migration-interop.yml` (dispatch-only; each run needs Clark's
  go) takes an ElastiCache Redis OSS 7.1 cache and a MemoryDB Valkey
  cluster through every path: their backups into Kythira, bulk copies
  both ways under writes as IAM users, and Kythira's exports seeding new
  caches, each step verified, with a cost report and teardown on failure
  (`.kiro/specs/redis-migration-tooling/` task 10, Requirement 14).
