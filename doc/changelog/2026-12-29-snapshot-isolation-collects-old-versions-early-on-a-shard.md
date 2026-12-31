- **Snapshot isolation collects old versions early on a shard that holds
  too many.** Every write under snapshot isolation keeps the version it
  replaced for ten minutes, whatever that costs, so a shard of hot keys
  held every write of the last ten minutes. A shard whose old versions
  hold more than `KYTHIRA_REDIS_TXN_VERSION_BUDGET_BYTES` (256 MiB by
  default) is now collected to an oracle timestamp one minute old, and
  never past the start of a transaction that holds a key on the shard.
  The old versions are measured by what collecting them frees: a list's
  versions share the chunks their writes did not touch, so 1,000 pushes
  of 100-byte elements leave 7 MB of old versions, where counting each
  version's whole list gave 58 MB. The leader reports the figure as
  `kythira.multiraft.txn.gc.version_bytes`, and an early collection as
  `kythira.multiraft.txn.gc.versions` with `trigger=pressure`. A `WATCH`
  left open over a minute on such a shard can fail its `EXEC`; nothing
  else reads old versions, since the change feed, replicas, `SCAN` and
  RDB exports read each key's newest value.
