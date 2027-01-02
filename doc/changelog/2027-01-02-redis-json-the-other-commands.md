- **Redis JSON: the other commands.** `JSON.NUMINCRBY`,
  `JSON.NUMMULTBY`, `JSON.STRAPPEND`, `JSON.STRLEN`, `JSON.ARRAPPEND`,
  `JSON.ARRINDEX`, `JSON.ARRINSERT`, `JSON.ARRLEN`, `JSON.ARRPOP`,
  `JSON.ARRTRIM`, `JSON.OBJKEYS`, `JSON.OBJLEN`, `JSON.CLEAR`,
  `JSON.TOGGLE`, `JSON.MERGE`, `JSON.RESP`, `JSON.DEBUG` and `JSON.GET`'s
  `FORMAT EXPAND`/`EXPAND1` answer as RedisJSON 2.8 does in RESP2 and
  RESP3, and JSON writes raise the module's `json.*` keyspace events.
  `DUMP`/`RESTORE` of documents, `MULTI` and scripts follow in task 49's
  later parts (`doc/redis-gateway.md`, *JSON*;
  `.kiro/specs/redis-general-data-types/` task 49).
