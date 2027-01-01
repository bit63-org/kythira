- **Redis bit commands.** `SETBIT`, `GETBIT`, `BITCOUNT` (with `BYTE` or
  `BIT` ranges), `BITPOS` and `BITOP` work on string values as in Redis
  7.4, with the same errors in the same order, in `MULTI` and in scripts,
  once the cluster runs `KYTHIRA.FORMAT UPGRADE 11`. A `BITOP` over keys
  on two groups is one transaction. 4,000 answers recorded from Redis
  7.4.12 check them.
