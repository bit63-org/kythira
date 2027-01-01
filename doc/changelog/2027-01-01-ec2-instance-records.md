- **EC2 keeps instance records and describes them.** The instance
  group's records and `DescribeInstances`, `DescribeInstanceStatus`,
  `DescribeInstanceAttribute` and `ModifyInstanceAttribute` over them
  (ec2-compatible-api task 13, first part). Instance states move only by
  transitions that name where they may start from, so a retried or late
  workflow step never undoes a newer one. Status checks follow the
  server: `insufficient-data` while its link is down, `impaired` once
  the operator declares it lost. Nothing launches instances yet, and
  `ec2_node` serves none of it until it hosts the instance group.
