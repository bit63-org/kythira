- **khold answers EC2's snapshot calls.** khold's hosted controller now
  implements the volume backend's snapshot calls (ec2-compatible-api
  task 12): EC2's `CreateSnapshot`, `DeleteSnapshot` and
  `DescribeSnapshots` reach khold's snapshot records, and `CreateVolume`
  from a snapshot, a registered image's manifest or `CopyVolumes`
  becomes a khold restore or clone. A deleted snapshot stays `deleting`
  until khold has swept its data. `ec2_node` serves none of it until it
  hosts khold volume groups.
