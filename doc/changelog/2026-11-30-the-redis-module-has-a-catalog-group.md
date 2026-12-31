- **The Redis module has a catalog group.** `KYTHIRA.FORMAT UPGRADE 4`
  founds one small Raft group on the data nodes that holds the module's
  cluster-wide state, starting with cluster settings (`KYTHIRA.CATALOG
  GET`, `SET`, `DEL`, `LIST`, `VERSION`, `STATUS`). Every node reads it,
  from its own replica or a cached copy, and a write replies only once
  every gateway has the new version. The replica moves with
  `KYTHIRA.EVACUATE`. Replicated ACL users, function libraries, the
  keyspace-notification flags and the keyspace mode will live there
  (`.kiro/specs/redis-general-data-types/` phase 2, task 23). A cluster
  that never upgrades runs nothing new. The phase 2 commands' ids are
  registered too, as planned. See `doc/redis-gateway.md`, "The catalog
  group".
