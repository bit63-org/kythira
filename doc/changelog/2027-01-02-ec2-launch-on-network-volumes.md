- **EC2 launches instances on network volumes.** An AMI whose root is
  an EBS snapshot launches on a volume restored from it, and
  `BlockDeviceMapping` entries with `Ebs` add volumes at launch; each
  is created with CreateVolume's checks, tagged from the `volume` tag
  specification, attached once the VM exists, and deleted on
  termination when `DeleteOnTermination` says so (ec2-compatible-api
  task 13, fourth part). Instance-store mappings beyond the root are
  still refused.
