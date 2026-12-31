- **Snapshot isolation snapshots stop writing every version whole.**
  A key's versions share the chunks their writes did not touch, but a
  snapshot wrote each version's whole body: a hot list's snapshot, split
  or move grew with its length times its writes, and a replica that
  installed one held every version in full. Format level 7 writes each
  chunk once per key, with later versions referring to it, and a
  restored replica shares the chunks as the leader does. 1,000 pushes of
  100-byte elements now snapshot in 6.6 MB instead of 52 MB. Raise a
  cluster with `KYTHIRA.FORMAT UPGRADE 7`; snapshots written below it
  still load. A build without scripts stays at level 4.
