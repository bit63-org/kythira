- **EC2 can snapshot an instance's volumes and make an AMI from it.**
  `CreateSnapshots` and `CreateImage` take every network volume of an
  instance at one crash-consistent cut; CreateImage registers the
  image straight away and DescribeImages shows it `pending` until the
  snapshots complete (ec2-compatible-api task 13, sixth part). The
  guest is not shut down first even without `NoReboot`, as there is no
  guest agent to ask. The calls reach `ec2_node` when instances are
  wired in.
