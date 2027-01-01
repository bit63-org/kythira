- **ec2_node serves EBS snapshots and AMIs.** With the volume operations
  (`EC2_KMS_ENDPOINT`), ec2_node's data layer now also answers
  `CreateSnapshot`, `DeleteSnapshot`, `DescribeSnapshots`, the fast
  snapshot restore calls and the AMI calls (ec2-compatible-api task 12).
  Images are kept in the catalog group. To register images from
  manifests (`ImageLocation`), set `EC2_IMAGE_STORE=ID=PATH` to the
  region's image store file, in the format oar-blk and khold_node read,
  with the ID the restoring nodes know it by. Without it `ImageLocation`
  is refused.
