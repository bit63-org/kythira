- **Migration passwords sealed in the catalog.** `KYTHIRA.MIGRATE
  SECRET SET <name> <password>` seals a password for the other side of
  a migration under the cluster's KMS provider and keeps it in the
  catalog; `REPLICAOF`, `KYTHIRA.MIGRATE FROM|TO|VERIFY` and the
  `migration` role name it as `SECRET <name>`, and any worker opens it
  when it runs or resumes the job. `SECRET LIST`, `DEL` and `ROTATE`
  (re-seal under the current key). The plain value is never stored,
  logged or audited (`.kiro/specs/redis-migration-tooling/` task 11e).
