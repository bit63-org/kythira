- **Redis streams have consumer groups.** `XGROUP`, `XREADGROUP`, `XACK`,
  `XPENDING`, `XCLAIM`, `XAUTOCLAIM` and `XINFO GROUPS`/`CONSUMERS` answer
  as Redis 7.4 does, at the new format level 10 (`KYTHIRA.FORMAT UPGRADE
  10`). Deliveries and claims take the log entry's command time, so every
  replica keeps the same pending entries; groups travel in snapshots,
  `MULTI`, scripts, `DUMP`/`RESTORE` and RDB files (types 15, 19 and 21),
  and a Kythira `DUMP` of a stream with groups restores unchanged on
  every Redis and Valkey version in the golden set. `XREADGROUP BLOCK`
  does not wait yet.
