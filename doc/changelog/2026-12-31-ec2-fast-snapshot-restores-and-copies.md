- **EC2 builds fast snapshot restores and CopyVolumes over khold.**
  `EnableFastSnapshotRestores`, `DisableFastSnapshotRestores` and
  `DescribeFastSnapshotRestores` keep snapshot and zone pairs (at most
  50 per account); a volume restored in an enabled zone is copied whole
  at khold's fast rate and stays `creating` until it is. `CopyVolumes`
  clones a volume within its lineage while the source keeps serving,
  with the source's size, class and key (ec2-compatible-api task 12).
  Served once `ec2_node` hosts a volume group.
