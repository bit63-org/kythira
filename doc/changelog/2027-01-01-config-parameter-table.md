- **`CONFIG` knows every Redis 7.4 parameter.** `CONFIG GET` and
  `CONFIG SET` cover Redis 7.4's 188 parameters with Redis's aliases,
  bounds, defaults, value forms (`1mb`, `10%`, enums) and error texts, and
  a `SET` is stored once for the whole cluster in the catalog group.
  `maxclients`, `timeout`, `slowlog-log-slower-than`, `slowlog-max-len`,
  `latency-monitor-threshold` and `notify-keyspace-events` take effect on
  every gateway at once; the memory parameters are stored for the memory
  policies to come; the rest are accepted and reported with no effect.
  `CONFIG RESETSTAT` clears the node's statistics and `CONFIG REWRITE`
  answers `OK`. `CONFIG GET notify-keyspace-events` now prints `n` where
  Redis does, and `CONFIG SET` of a bad value answers Redis's own message
  (`.kiro/specs/redis-general-data-types/` task 45).
