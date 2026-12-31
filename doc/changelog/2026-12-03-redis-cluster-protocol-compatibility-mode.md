- **Redis Cluster protocol compatibility mode.** With
  `KYTHIRA_REDIS_CLUSTER_MODE=on` each gateway answers `CLUSTER SLOTS`,
  `SHARDS`, `NODES`, `INFO`, `MYID`, `MYSHARDID` and `KEYSLOT` as a
  one-node cluster owning every slot (itself, or
  `KYTHIRA_REDIS_CLUSTER_ANNOUNCE`), plus `READONLY`, `READWRITE` and
  `ASKING`, so clients that insist on a cluster endpoint connect and send
  every command to the gateway they reached. Multi-key commands and
  `MULTI` blocks keep Redis's one-slot rule (`-CROSSSLOT`) unless
  `KYTHIRA_REDIS_CLUSTER_CROSS_SLOT=allow`. Off by default; build switch
  `CONFIG_REDIS_GATEWAY_CLUSTER`. The slot keyspace with per-range
  topology and `-MOVED`/`-ASK` is the rest of
  `.kiro/specs/redis-general-data-types/` task 32. See
  `doc/redis-gateway.md`, "Cluster mode".
