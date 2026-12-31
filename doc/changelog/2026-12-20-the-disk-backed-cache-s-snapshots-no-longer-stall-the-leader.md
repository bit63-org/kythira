- **The disk-backed cache's snapshots no longer stall the leader.** An
  automatic snapshot waited for the chunk store's fsync under the Raft
  node's mutex; on a busy disk the leader went ~2 s without heartbeats and
  lost its leadership mid-PUT. The node now captures the state and saves
  it once the chunks it names are synced. The cache cluster test's
  throughput matrix gives each cell a time budget so a slow shared disk
  shortens it rather than timing it out.
