- **The khold controller takes snapshots.** It now runs a snapshot from
  start to end: it commits each snapshot and its cut before telling any
  server, holds writes on every stripe group of every volume in the set
  while the cut is taken, has each group's leader upload its share, and
  has its host assemble the manifest, retrying after a failure up to a
  limit. Deleting a snapshot sweeps the lineage's objects that nothing
  else uses, and a lineage keeps its key while any of its snapshots
  remain, even after its volumes are gone. Servers now say which groups
  each answer covers, and confirm an aborted cut only once no copy keeps
  it (khold task 27f, controller half; the test controller's S3 side
  comes next).
