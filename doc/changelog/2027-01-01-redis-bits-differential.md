- **Redis bitmaps and HyperLogLog are checked against Redis, Valkey and
  client libraries.** The differential generator (version 7) runs the
  bit and HyperLogLog commands on their own keys, and redis-py's 17 and
  go-redis's 11 bitmap and HyperLogLog tests run at format level 11. The
  checks found three bugs, now fixed: `PFCOUNT` through a front end
  without data answered `WRONGTYPE` for every existing sketch; `PFADD`
  and `PFCOUNT` asked for both read and write access where Redis asks
  only for write and only for read, and `BITFIELD` with only `GET`
  operations asked for write access too; and `GEOSEARCHSTORE` and
  `GEORADIUS … STORE` checked the destination's access only after the
  search, so a failing search answered with its own error rather than
  `NOPERM`.
