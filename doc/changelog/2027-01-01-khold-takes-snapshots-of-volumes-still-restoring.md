- **khold takes snapshots of volumes still restoring.** A volume
  restored from a snapshot, or cloned from another volume, could not be
  snapshotted until every chunk had been copied from its source. Now
  each snapshot records which chunks were still to copy when it was
  taken, and its upload fills the blocks the guest never wrote in them
  from the source, so the snapshot holds what a read at that moment
  returned. The source snapshot, or the clone's source cut, is kept
  until such a snapshot finishes. Volumes restored from a snapshot of
  another encryption key still refuse until they are copied (khold
  task 28).
