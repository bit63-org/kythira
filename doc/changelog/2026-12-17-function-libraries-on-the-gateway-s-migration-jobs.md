- **Function libraries on the gateway's migration jobs.** `KYTHIRA.RDB
  IMPORT` and a replica's full sync load a file's `FUNCTION2` libraries;
  `KYTHIRA.RDB EXPORT` and the sync Kythira sends a Redis replica write
  the cluster's libraries; `KYTHIRA.MIGRATE FROM` and `TO` copy them
  with `FUNCTION LIST WITHCODE` and `FUNCTION LOAD REPLACE`. A library
  the other side refuses is a refusal in the job's record, never lost
  silently (`.kiro/specs/redis-migration-tooling/` task 11b).
