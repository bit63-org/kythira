- **A gateway on RocksDB compacts its log.** `persistent_kv_state_machine`
  could not be asked to sync, and RocksDB syncs only when asked, so the
  durable applied index never moved and a `redis_gateway_node` with
  `KYTHIRA_CACHE_PERSISTENCE=engine` kept its whole Raft log, however long.
  It now has `sync_durable()`, and `transactional_state_machine` passes it
  through, so the node syncs before compacting as it already did for the
  test machines.
