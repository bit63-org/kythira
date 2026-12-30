- **khold volumes in a running EC2 deployment.** When
  `EC2_VOLUME_BACKENDS` gives a volume class to khold, ec2_node runs
  khold's controller beside the hold master on the volume group's
  leader, and the next leader takes it over from what Raft committed.
  Its layouts reach the storage servers signed, the same way hold's
  configs do. Operators add a khold node with `AddStorageServer` and
  `"Backend": "khold"`; its drives come from its own capacity reports.
  An ec2_node built without the khold module refuses a khold class at
  startup.
