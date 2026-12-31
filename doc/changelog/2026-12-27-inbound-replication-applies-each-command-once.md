- **Inbound replication applies each command once.** A proposal that
  timed out can still commit, so the replication worker's retry could
  apply a command twice or more: after a partition that cut every Raft
  link, one `RPUSH` landed nine times. Format level 6 adds stream fences.
  The worker wraps each proposal with its job, the replication id and
  the command's offset, and each group applies a fenced command once.
  The fences travel in snapshots, go to both children of a split, and
  take the higher position on a merge. Snapshots and disk-store meta
  records written below level 6 still load. Raise a cluster with
  `KYTHIRA.FORMAT UPGRADE 6`. A build without scripts stays at level 4.
