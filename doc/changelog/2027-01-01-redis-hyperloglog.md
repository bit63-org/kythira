- **Redis HyperLogLog: `PFADD`, `PFCOUNT` and `PFMERGE`.** Sketches are
  Redis's own bytes (sparse and dense), so they move to and from Redis
  with `DUMP`/`RESTORE` or RDB and count the same; answers and errors
  match Redis 7.4.12, in `MULTI` and in scripts, at format level 11.
  `PFCOUNT` never writes its cached count back (D14).
