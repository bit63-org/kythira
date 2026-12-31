- **Redis slot keyspace.** `KYTHIRA_REDIS_KEYSPACE=slot` routes keys by
  Redis hash slot (`u16 BE slot || key`), so each group owns a slot range,
  `{tag}` keys share a group, and splits cut only at slot boundaries.
  `CLUSTER SLOTS`, `SHARDS` and `NODES` then name each range's leader's
  gateway, `COUNTKEYSINSLOT` and `GETKEYSINSLOT` answer, and
  `KYTHIRA_REDIS_CLUSTER_REDIRECTS=on` answers `-MOVED` for a slot another
  node leads (`ASKING` and `READONLY` replica reads are served in place).
  Keys are still stored and replied exactly as written. multi_raft gains a
  `routing_key` hook (a key's shard-map position), and the transaction
  layer slices its maps by position on a split. The slot keyspace needs
  the in-memory store and the data role on every node. See
  `doc/redis-gateway.md`, "The slot keyspace".
