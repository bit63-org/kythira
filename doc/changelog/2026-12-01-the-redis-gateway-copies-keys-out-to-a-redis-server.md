- **The Redis gateway copies keys out to a Redis server.** `KYTHIRA.MIGRATE
  TO host:port` sends the cluster's keys with `SCAN`, `DUMP` and pipelined
  `RESTORE`, to each primary of a cluster-mode target by slot, stepping the
  payload down to RDB 10 or 9 for older servers, and writing type by type
  under a temporary name, renamed into place, where `RESTORE` is refused.
  Checked against another Kythira cluster, Redis 7.0 and 8.4, Valkey 9.0
  and a three-primary Redis Cluster. See "Copying keys out to a server".
