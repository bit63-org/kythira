- **Metal hosts name their racks.** The metal registry keeps rack
  records (`RegisterRack`, `UpdateRack`, `DescribeRacks`) naming the
  network spine and power domain, a host names its rack, and
  `DescribeHosts` shows a racked host's failure domains, which EC2, khold
  and S3 will place by. Registry entries and snapshots written before
  still load (`.kiro/specs/metal-host-lifecycle/` task 2b).
