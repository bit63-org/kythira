- **`TIME`, `LOLWUT`, `LATENCY`, `WAITAOF`, the rest of `MEMORY` and
  every `INFO` section.** The gateway answers `TIME`; `LOLWUT` with
  Redis 5's and 6's pictures; `LATENCY LATEST|HISTORY|GRAPH|DOCTOR|
  RESET|HISTOGRAM` for commands at least
  `KYTHIRA_REDIS_LATENCY_MONITOR_THRESHOLD_MS` long (off by default, as
  in Redis); `WAITAOF`, which answers at once because every write is on
  a quorum's disks before its reply; and `MEMORY STATS`, `DOCTOR`,
  `MALLOC-STATS` and `PURGE`. `INFO` now has every section and field
  Redis 7.4 has, with Kythira's values where it has them and Redis's idle
  values elsewhere, so tools that read a field without checking find it
  (`.kiro/specs/redis-general-data-types/` task 45).
