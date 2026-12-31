- **The Redis gateway serves sorted sets.** `ZADD` (with `NX`, `XX`,
  `GT`, `LT`, `CH` and `INCR`), `ZINCRBY`, `ZREM`, `ZCARD`, `ZCOUNT`,
  `ZLEXCOUNT`, `ZSCORE`, `ZMSCORE`, `ZRANK`, `ZREVRANK`, `ZRANGE` and
  the legacy range commands, `ZREMRANGEBYRANK|SCORE|LEX`, `ZPOPMIN`,
  `ZPOPMAX` and `ZRANDMEMBER` answer as Redis 7.4 does, scores printed
  byte for byte as Redis prints them, in RESP2 and RESP3
  (`.kiro/specs/redis-general-data-types/` task 37, first part). They
  need format level 8: after rolling every node onto this build, run
  `KYTHIRA.FORMAT UPGRADE 8` once; until then they answer the format
  refusal, and a build without Lua does not have them. `DUMP`,
  `RESTORE`, RDB import and export, the key copier and the verifier
  carry sorted sets too. The rest of the group (`ZRANGESTORE`, `ZMPOP`,
  `ZSCAN`, `ZINTER`/`ZUNION`/`ZDIFF` and their `STORE` forms,
  `ZINTERCARD`, the blocking pops, and sorted sets in `MULTI` and
  scripts) follows.
