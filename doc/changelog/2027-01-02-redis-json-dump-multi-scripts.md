- **Redis JSON in DUMP, RESTORE, MULTI and scripts.** `DUMP` of a JSON
  document answers Redis 8's own bytes (RDB 12, `ReJSON-RL` module type,
  encoding version 3), `RESTORE`, imports, key copies and `MIGRATE`
  carry documents, and the JSON commands queue in `MULTI` and run from
  Lua scripts with Redis 8.0.6's replies (`doc/redis-gateway.md`,
  *JSON*; `.kiro/specs/redis-general-data-types/` task 49).
