- **Migration credentials by reference.** `REPLICAOF` and `KYTHIRA.MIGRATE
  FROM|TO|VERIFY` take the other side's password as `PASSWORD-FILE` (a
  file in the migration directory) or `PASSWORD-ENV` (a
  `KYTHIRA_MIGRATE_*` variable), read at each start and resume; the job
  keeps only the reference, so a copy or verification resumes on any
  worker. Endpoints can be `redis://` or `rediss://` URLs, and `INSECURE`
  skips certificate checks with a warning at every connection
  (`.kiro/specs/redis-migration-tooling/` task 8, Requirements 10.2-10.3).
