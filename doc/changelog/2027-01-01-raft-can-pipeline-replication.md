- **Raft can pipeline replication.** A leader kept one entry-carrying
  AppendEntries in flight per follower, so a deep queue of writes waited
  a whole round trip for every batch (khold's loopback QD32 random writes
  stayed near 830 IOPS). The new `raft_configuration` field
  `_max_appends_in_flight` lets it send up to that many batches to a
  follower before the first reply, each built from where the one before
  it ends, and only behind a full batch, so small writes still
  coalesce into one batch per round trip. A batch that fails or comes back refused takes the batches
  after it out of the window, and a refused pipelined batch (the
  follower had not taken the one before it yet) leaves `next_index`
  where it is, so a transport that reorders requests costs resends,
  never a snapshot or a lost write. The default stays 1, which is the
  old behaviour, so no service changes until it opts in.
