- **A persistent leader sends its snapshot as files.** When a follower is
  behind a persistent group's compacted log, the leader checkpoints its
  engine at the applied index and streams the files one chunk at a time.
  Followers at the same point share one checkpoint; an unused one is kept
  for `_snapshot_checkpoint_max_unused_age` (10 minutes) so a retry reuses
  it, and is deleted when a newer one is taken or the node steps down.
  `raft_snapshot_checkpoints` and `raft_snapshot_checkpoint_bytes` report
  what is held. Log compaction for persistent groups stays off by default
  for now.
