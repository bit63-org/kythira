- **Transaction ids carry 128 random bits.** Each
  `transaction_coordinator` seeded its own `std::mt19937_64` with one
  32-bit `std::random_device` draw, and the Redis gateway builds a new
  coordinator for every `EXEC`, so ids had 32 bits of entropy: about a
  16% chance of a repeat across the ~37k transactions of one Redis
  `txn_bank_chaos_test` run. A repeated id loses a write: the second
  transaction's prepare finds the first one's `committed` settle marker
  on a shared key, takes itself for a replay and installs nothing, so a
  transfer applies on one account only (the bank total read 802 instead
  of 800). The read barrier of #1245 tripled that test's throughput,
  which is why it began to fail. Ids now come from `make_txn_id()`: a
  per-thread engine seeded with 256 bits through `std::seed_seq`, also
  used for plain multi-Raft writes.
