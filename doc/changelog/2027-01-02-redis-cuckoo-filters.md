- **Redis cuckoo filters: `CF.RESERVE`, `CF.ADD`, `CF.ADDNX`,
  `CF.INSERT`, `CF.INSERTNX`, `CF.EXISTS`, `CF.MEXISTS`, `CF.COUNT`,
  `CF.DEL`, `CF.COMPACT`, `CF.INFO`, `CF.DEBUG`, `CF.SCANDUMP` and
  `CF.LOADCHUNK`.** At format level 17, with
  `CONFIG_REDIS_GATEWAY_PROBABILISTIC`, Kythira serves Redis 8's cuckoo
  filters answer for answer with RedisBloom 8.0: the same fingerprint in
  the same slot for every item, through kicks, new filters and
  compaction, so `SCANDUMP` and `LOADCHUNK` copy a filter between Kythira
  and Redis either way; `TYPE` names the value `MBbloomCF`
  (`doc/redis-gateway.md`, *Probabilistic types*;
  `.kiro/specs/redis-general-data-types/` task 50).
