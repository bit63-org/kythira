- **Sorted sets gain their multi-key commands.** `ZUNION`, `ZINTER`,
  `ZDIFF`, `ZUNIONSTORE`, `ZINTERSTORE` and `ZDIFFSTORE` (with `WEIGHTS`
  and `AGGREGATE`), `ZINTERCARD`, `ZRANGESTORE`, `ZMPOP` and `ZSCAN`
  answer as Redis 7.4 does, and sorted-set commands now queue inside
  `MULTI` and run in scripts (`.kiro/specs/redis-general-data-types/`
  task 37, second part). Reads take their keys from any groups; stores
  and `ZMPOP` over several groups commit as a transaction. Like the
  rest of the group they need format level 8.
