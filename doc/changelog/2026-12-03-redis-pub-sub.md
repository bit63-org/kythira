- **Redis pub/sub.** `SUBSCRIBE`, `UNSUBSCRIBE`, `PSUBSCRIBE`,
  `PUNSUBSCRIBE`, `PUBLISH` and `PUBSUB` work, in RESP2 subscriber mode and
  with RESP3 pushes. Subscriptions live on the gateway holding the
  connection; `PUBLISH` delivers there and sends the message to every other
  gateway the node knows, at most once and never through Raft, and counts
  local receivers as Redis Cluster does. ACL lines gain `allchannels`,
  `&pattern` and `resetchannels`, with no channel granted by default as in
  Redis 7, and the `@pubsub` category; a subscriber whose channels an ACL
  change revokes is disconnected, and so is one that stops reading past the
  output buffer limit. On by default with `CONFIG_REDIS_GATEWAY_PUBSUB`
  (`.kiro/specs/redis-general-data-types/` task 29). See
  `doc/redis-gateway.md`, "Pub/sub".
