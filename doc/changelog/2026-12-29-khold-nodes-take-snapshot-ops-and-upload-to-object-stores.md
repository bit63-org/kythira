- **khold nodes take snapshot ops and upload to object stores.** A node
  now reads signed snapshot ops (prepare, commit, abort, upload) from an
  op directory, the way it reads layouts, checking each signature and
  that it names this server, and taking each op once. It can also be
  given the object stores snapshots go to (`KYTHIRA_KHOLD_SNAPSHOT_STORES`,
  one file per store in the format oar-blk reads image stores in), so a
  running `khold_node` can upload a snapshot's columns for the first
  time (khold task 27f).
