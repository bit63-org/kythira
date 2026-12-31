- **The Redis gateway copies keys in from a live server.** `KYTHIRA.MIGRATE
  FROM host:port` runs a copy job for sources that refuse replication:
  `SCAN` and `DUMP` over every primary of a cluster-mode source (found by
  `CLUSTER SLOTS`, following `MOVED` and `ASK`), a type-by-type read where
  `DUMP` is refused, then a final pass that re-copies the keys keyspace
  notifications named (`NOTIFY enable` turns them on and restores them
  afterwards) or, without notifications, a second walk. `RATE` and `BYTES`
  pace it; `MATCH`, `DB`, `PREFIX` and `ON-CONFLICT` choose what lands.
  Checked against another Kythira cluster, Redis 7.0 and 8.4, Valkey 9.0
  and a three-primary Redis Cluster. See `doc/redis-gateway.md`, "Copying
  keys in from a server".
