- **Redis keyspace migration.** `KYTHIRA.KEYSPACE MIGRATE TO slot|ordered`
  moves a live cluster between the ordered and slot keyspaces. Each data
  node of the cluster build (in-memory store, transactions on) runs both
  keyspaces' hosts. The migration founds the target's groups, switches
  commands to it, and moves each key in one transaction that installs it
  in the target and removes it from the source; a command moves the keys
  it names first, and each node's copier moves the rest from the source
  groups it leads. When the source is empty the catalog records the cut-
  over and every node destroys the source's groups. `STATUS` reports the
  state and the keys left; `ABORT` pauses the copier, and a later
  `MIGRATE` to the same target finishes the job. `SCAN`, `KEYS`, `DBSIZE`,
  `RANDOMKEY` and `INFO keyspace` read both keyspaces while keys move.
  Front ends without data run both keyspaces' hosts as well and serve
  through a migration.
