- **Redis maxmemory policies evict.** With `CONFIG SET maxmemory` and a
  `maxmemory-policy` of `allkeys-lru`, `volatile-lru`, `allkeys-lfu`,
  `volatile-lfu`, `allkeys-random`, `volatile-random` or `volatile-ttl`,
  each node keeps the groups it leads within its budget, split among
  them by size, evicting as the policy says on the policy tick.
  `OBJECT FREQ` answers under an LFU policy, and `INFO` reports
  `maxmemory` and the policy. `KYTHIRA_REDIS_MAX_SHARD_BYTES` still caps
  each shard (`doc/redis-gateway.md`, *Memory policies*;
  `.kiro/specs/redis-general-data-types/` task 47).
