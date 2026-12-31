- **`KYTHIRA.RDB EXPORT` writes RDB files real servers load.** The
  cluster's keys export as RDB 10, 11 (default), 12 or Valkey 9's 80, each
  loaded and checked in the pinned Redis 7.2-8.4 and Valkey 7.2-9.0
  servers. Each group is read at its own applied index, recorded in the
  file's `AUX` fields; the file is written aside and renamed into place.
  `doc/redis-gateway.md` gives the S3 bucket policies ElastiCache and
  MemoryDB need to restore one.
