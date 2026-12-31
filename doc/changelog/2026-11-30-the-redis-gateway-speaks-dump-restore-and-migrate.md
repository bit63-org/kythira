- **The Redis gateway speaks `DUMP`, `RESTORE` and `MIGRATE`.** Values move
  in Redis's own RDB serialization: `DUMP` answers in RDB 11, which every
  Redis 7.2-8.4 and Valkey 7.2-9.0 restores, and `RESTORE` reads what any
  of them writes (RDB 9-12 and Valkey 9's 80), for strings, hashes, sets
  and lists. `MIGRATE` sends keys to another Redis-protocol server by
  `DUMP` + `RESTORE` (with `COPY`, `REPLACE`, `AUTH`, `AUTH2` and `KEYS`)
  and refuses a gateway of its own cluster. `OBJECT` gains `REFCOUNT`,
  `IDLETIME`, `FREQ` and `HELP`, and `OBJECT ENCODING` reports a hash as a
  listpack up to 512 fields, Redis's compiled-in default. The value codec
  (`redis_rdb.hpp`) is pinned against every reference server's own `DUMP`
  output and restore-checked in each, and is what the RDB import and
  export of `.kiro/specs/redis-migration-tooling/` build on. See
  `doc/redis-gateway.md`, "Serialization and key migration".
