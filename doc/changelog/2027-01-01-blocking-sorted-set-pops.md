- **Sorted sets gain their blocking pops.** `BZPOPMIN`, `BZPOPMAX` and
  `BZMPOP` wait for a member as the blocking list pops do, woken by any
  write to a watched key, and answer as Redis 7.4 does
  (`.kiro/specs/redis-general-data-types/` task 37). `COMMAND GETKEYS`
  and cluster-mode key checks now name the keys of `ZMPOP`, `ZUNION`,
  `ZINTER`, `ZDIFF`, `ZINTERCARD` and the `STORE` forms, scripts must
  declare those keys, and ACL key permissions for sorted-set commands
  follow Redis's key specifications (a pop or `ZINCRBY` needs read
  access too).
