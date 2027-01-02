- **Redis Bloom filters: `BF.RESERVE`, `BF.ADD`, `BF.MADD`, `BF.INSERT`,
  `BF.EXISTS`, `BF.MEXISTS`, `BF.INFO`, `BF.CARD`, `BF.DEBUG`,
  `BF.SCANDUMP` and `BF.LOADCHUNK`.** Once the cluster is at format
  level 17 (`KYTHIRA.FORMAT UPGRADE 17`), a build with
  `CONFIG_REDIS_GATEWAY_PROBABILISTIC` (on by default) serves Redis 8's
  Bloom filters answer for answer with RedisBloom 8.0, the same bits
  for every item, so `SCANDUMP` and `LOADCHUNK` copy a filter between
  Kythira and Redis either way; `TYPE` names the value `MBbloom--`.
  Cuckoo filters, count-min sketches, top-k, t-digests, `DUMP`, `MULTI`
  and scripts follow in task 50's later parts (`doc/redis-gateway.md`,
  *Probabilistic types*; `.kiro/specs/redis-general-data-types/`
  task 50).
