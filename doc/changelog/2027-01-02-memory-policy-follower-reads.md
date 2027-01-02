- **Redis memory policies count follower reads and honour `CLIENT
  NO-TOUCH`.** Reads that followers serve now reach the leader's LRU and
  LFU statistics when an eviction policy is set, `OBJECT FREQ` and
  `OBJECT IDLETIME` answer with the leader's statistics on any gateway,
  and a `CLIENT NO-TOUCH` connection changes them only through `TOUCH`
  (`doc/redis-gateway.md`, *Memory policies*;
  `.kiro/specs/redis-general-data-types/` task 47).
