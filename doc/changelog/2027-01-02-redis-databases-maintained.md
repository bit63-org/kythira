- **Redis databases 1-15 expire, evict, notify and flush.** The expiry
  sweep, eviction and the `noeviction` budget run in every database,
  transactions and `MULTI`/`EXEC` work in any of them with
  transactions on, keyspace notifications name the database,
  `INFO keyspace` lists each one, and `FLUSHALL` empties them all.
  A cluster using other databases no longer migrates to the slot
  keyspace, which has database 0 only (`doc/redis-gateway.md`,
  *Databases*; `.kiro/specs/redis-general-data-types/` task 44).
