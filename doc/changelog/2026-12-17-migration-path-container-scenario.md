- **Migration path container scenario.** `docker-redis-migration-paths-tests`
  (`services/redis/docker/migration-paths/`, run in the Redis module's
  container job) drives all six paths against Redis 7.2 and Valkey 8 in
  containers: RDB files both ways, Kythira as a replica and as a primary
  (with the link cut mid-stream), and bulk copy both ways against
  standalone and cluster-mode servers (with the source connection cut,
  the catch-up pass, and the type-by-type fallback for a user without
  `DUMP`), each ending in a `KYTHIRA.MIGRATE VERIFY` with no difference;
  round trips keep `DUMP` bytes (hashes and sets compared by content, as
  difference D2 allows); and a worker and a data node die mid-job while
  an import and a copy finish on the survivors. A job command's `WAIT`
  now polls the job store with a growing interval (20 ms up to 1 s): at
  a fixed 20 ms, a few waiters on the catalog-backed store kept its
  leader too busy to renew job leases (`.kiro/specs/
  redis-migration-tooling/` task 9; layer moves and function libraries
  on every path are task 11d).
