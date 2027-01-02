- **Redis JSON documents: `JSON.SET`, `JSON.GET`, `JSON.MGET`,
  `JSON.MSET`, `JSON.DEL`, `JSON.FORGET` and `JSON.TYPE`.** Once the
  cluster is at format level 16 (`KYTHIRA.FORMAT UPGRADE 16`), a build
  with `CONFIG_REDIS_GATEWAY_JSON` (on by default) serves Redis 8's
  JSON commands with JSONPath and legacy paths, answering as RedisJSON
  2.8 does; `TYPE` names the value `ReJSON-RL`. The other `JSON.*`
  commands, `DUMP`/`RESTORE` of documents, `MULTI` and scripts follow
  in task 49's later parts (`doc/redis-gateway.md`, *JSON*;
  `.kiro/specs/redis-general-data-types/` task 49).
