- **`kythira-redis-migrate export` and `verify`.** The stand-alone tool
  now writes any RESP server's databases and function libraries to an
  RDB file of a chosen version, and compares two servers key by key
  (type, value digest, deadline) with the verifier `KYTHIRA.MIGRATE
  VERIFY` uses. Copies and imports carry function libraries too
  (`.kiro/specs/redis-migration-tooling/` task 8, Requirements 8.4, 9.1).
