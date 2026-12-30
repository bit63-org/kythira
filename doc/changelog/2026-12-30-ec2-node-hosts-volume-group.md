- **`ec2_node` hosts the volume group.** A fifth data group holds the
  EBS volume records, the volume keys' lineages and the volume master's
  committed records. The member that leads it runs antikythera's hold
  volume master, rebuilt from the group whenever leadership moves; the
  other members send their volume calls there. With `EC2_KMS_ENDPOINT`
  and `EC2_KMS_SERVICE_ARN` set, the EBS volume operations are served.
  Volumes cannot be placed yet: no storage server registers with the
  master and nothing it decides reaches a server until task 12a-3c, so
  `CreateVolume` answers `InsufficientVolumeCapacity`.
