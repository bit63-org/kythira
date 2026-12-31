- **EC2 builds EBS snapshots over khold.** `CreateSnapshot`,
  `DeleteSnapshot` and `DescribeSnapshots`, and `CreateVolume` with
  `SnapshotId`, run over the volume backend (ec2-compatible-api task
  12, first part). The backend cuts and stores each snapshot; EC2 keeps
  what EBS shows besides and derives the state and progress from the
  backend. Snapshots are khold's only: a snapshot or restore of a hold
  volume answers `UnsupportedOperation`. A restore keeps the snapshot's
  KMS key, and a deleted snapshot keeps its lineage's key until its
  data is swept. `ec2_node` serves none of it until it hosts a volume
  group; `CreateSnapshots` and `CreateImage` move to task 13.
