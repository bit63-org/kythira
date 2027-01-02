- **The Redis gateway serves streams.** `XADD`, `XRANGE`, `XREVRANGE`,
  `XLEN`, `XDEL`, `XTRIM` and `XSETID` answer as Redis 7.4 does, once a
  cluster runs `KYTHIRA.FORMAT UPGRADE 9` (a build without Lua has no
  streams). IDs given as `*` come from the command time, so every replica
  agrees on them. Approximate trims (`~`) remove runs of 128 entries,
  where Redis removes its own nodes (D13). `XREAD`, `XINFO`, consumer
  groups and streams in `MULTI`, scripts and RDB files come later.
