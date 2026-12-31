- **Transactions run on persistent hosts.** `transactional_state_machine`
  now wraps a persistent state machine, and keeps its locks, records and
  settled entries in the engine's `txn` column family. Each entry's inner
  writes and transaction state go into one batch, so a crash cannot keep
  a commit and lose its lock release. A split or merge moves transaction
  state with the range. The bank workload passes on a persistent host.
