- **Snapshot reads no longer copy the whole group.** A Raft read
  barrier (`node::read_barrier`, `multi_raft::read_barrier`) confirms
  leadership and waits for the applied index exactly as `read_state`
  does, without serializing the state machine. The Redis gateway's
  snapshot reads (`txn_read_at_local`, `KYTHIRA.TXN READAT`), the RDB
  export and change feed's per-group barriers,
  `multi_raft_txn_client::read_at` and the timestamp oracle used
  `read_state` and threw its bytes away: on a 1.5 MB group each read
  held the node's mutex for about 70 ms, so leaders missed heartbeats
  and migration job leases expired under
  `KYTHIRA_REDIS_TXN_ISOLATION=snapshot`. A new gateway test checks
  that plain `HSET`/`RPUSH` streams lose nothing beside snapshot
  transactions on the same keys.
