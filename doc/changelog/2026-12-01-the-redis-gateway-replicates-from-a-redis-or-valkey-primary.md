- **The Redis gateway replicates from a Redis or Valkey primary.**
  `REPLICAOF host port` (and `SLAVEOF`) runs a replication job: the
  `PSYNC` handshake, the snapshot through the RDB importer (disk-based or
  disk-less), then the command stream with `MULTI` blocks, offsets
  acknowledged every second, and a lost link resumed with a partial
  resync. While it runs the front end refuses client writes with
  `-READONLY` and leaves expiry to the primary; `INFO replication` and the
  new `ROLE` command report the link, and `REPLICAOF NO ONE` makes the
  cluster writable again. Checked against Redis 7.0, Redis 8.4 and Valkey
  9.0 primaries. See `doc/redis-gateway.md`, "Replicating from a Redis
  primary".
