- **A stale AppendEntries rejection no longer pulls next_index back.**
  Heartbeats to one follower overlap, so a slow follower's rejections of
  earlier rounds kept arriving after a retry had already caught it up.
  The leader acted on each: it moved `next_index` back to the rejection's
  conflict hint and re-sent entries the follower held, and once the log
  was compacted past that hint, sent a caught-up follower a full
  snapshot. A rejection now counts only when it answers a request sent
  from the follower's current `next_index`; the others are logged as
  "Ignoring stale AppendEntries rejection" and dropped. The leader also
  emits `raft_follower_lag` (per target, leader last index minus the
  follower's match index) on each acknowledgement.
