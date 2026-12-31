- **Replicate-to-followers cases assert something.** The thirty
  placeholders in `raft_replicate_to_followers_property_test` now drive
  the shared three-node simulator cluster: parallel sends, next and match
  index movement, conflict-hint backtracking over a divergent log,
  snapshot hand-off to a follower behind the compacted log and
  AppendEntries from the snapshot boundary, batching and its limit, the
  leader commit index on the wire, majority commit with the leader
  counted, step-down on a higher term, retries, metrics and logs, and a
  thirty-first case for the stale rejection above. No placeholder suites
  remain. The test metrics recorder now keeps each metric's value.
