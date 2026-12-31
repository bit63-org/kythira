- **Raft groups can keep their state in a key-value engine.** A state
  machine satisfying `persistent_state_machine` keeps its state in the
  node's `kv_engine` (`memory_kv_engine`, or `rocksdb_kv_engine` below), and
  `node<Types>` takes a separate path for it. A restart starts at the
  engine's applied index without reloading anything, snapshots are
  metadata only, and reads return no bytes. Log compaction is off by
  default (`raft_configuration::_persistent_log_compaction`) until a leader
  can send such a group's snapshot, and object-store persistence engines
  are refused at compile time. `multi_raft` splits a persistent group by
  range and merges by adopting the neighbour's range, so neither copies a
  key; set `multi_raft_config::state_engine`. The Redis command set runs on
  the engine as `persistent_kv_state_machine` (Redis module).
