- **Migration jobs live in the catalog.** Once a cluster has a catalog,
  every front end answers `KYTHIRA.MIGRATE STATUS|PAUSE|RESUME|CANCEL`
  for every job, and a copy or verification with credentials by
  reference moves to another front end when its worker stops. File jobs
  stay on their node; finished jobs are kept 7 days, at most 100
  (`.kiro/specs/redis-migration-tooling/` task 2 follow-up, Requirement
  11.3).
