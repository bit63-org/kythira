- **EC2 launches, stops, starts and terminates instances.**
  `RunInstances`, `StopInstances`, `StartInstances` and
  `TerminateInstances` run as workflows on the fleet's servers
  (ec2-compatible-api task 13, second part): placement first, so a
  `MinCount` that cannot fit makes nothing; each instance gets its
  interface and a root volume from its image's manifest on the server;
  a failed step undoes the earlier ones and leaves the instance
  `terminated` with EC2's reason. An instance started again goes back to
  the server holding its root. Images rooted in EBS snapshots, block
  device mappings and security groups at launch are refused for now,
  and `ec2_node` serves none of it until it hosts the instance group.
