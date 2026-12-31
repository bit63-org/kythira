- **Redis sharded pub/sub.** `SSUBSCRIBE`, `SUNSUBSCRIBE` and `SPUBLISH`
  work, and `PUBSUB SHARDCHANNELS|SHARDNUMSUB` report them. A shard
  channel routes like a key: gateways register their subscriber counts
  with the channel's group leader under a 30-second lease, and
  `SPUBLISH`, forwarded one hop to that leader, fans out to the registered
  gateways and counts every registered subscriber. The table is soft
  state, never replicated; gateways re-register when the leader moves
  (`.kiro/specs/redis-general-data-types/` task 30, sharded half). See
  `doc/redis-gateway.md`, "Sharded channels".
