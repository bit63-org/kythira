- **The Redis gateway serves the geo commands.** `GEOADD`, `GEODIST`,
  `GEOHASH`, `GEOPOS`, `GEOSEARCH`, `GEOSEARCHSTORE` and the deprecated
  `GEORADIUS` family answer as Redis 7.4 does, over sorted sets with
  Redis's 52-bit geohash scores, so any `Z*` command reads a geo set
  (`.kiro/specs/redis-general-data-types/` task 38). They need format
  level 8, as sorted sets do. Searches run on the node that serves the
  read, and a store writes the members that search found (difference
  D12): distance maths is not bit-identical across platforms, so it never
  runs where replicas apply entries, and scripts refuse the geo commands
  that measure distances. `@geo` is a new ACL category.
