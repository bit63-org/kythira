- **Persistent groups compact their logs by default.** A follower that
  falls behind now catches up through a file snapshot, so
  `_persistent_log_compaction` defaults to on. `_persistent_sync_lag_entries`
  now defaults to 1: with the old 0 an engine that syncs only when asked,
  like RocksDB, never let the log compact.
