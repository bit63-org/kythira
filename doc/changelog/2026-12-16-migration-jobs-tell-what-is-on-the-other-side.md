- **Migration jobs tell what is on the other side.** Copies and
  verifications record the peer (Redis, Valkey or Kythira with its
  version; ElastiCache, MemoryDB or another managed service), start a
  copy out at the payload version the peer reads, and name themselves
  `kythira-migrate` with `CLIENT SETINFO` on every connection
  (`.kiro/specs/redis-migration-tooling/` task 8, Requirement 1.5).
