- **EC2 can attach network volumes to running instances.**
  `AttachVolume` and `DetachVolume` plug an EBS volume into a storage
  function the instance's server reserves for it, and take it out
  again; a stop or termination retires the attachment, a start makes
  it again, and a termination deletes the volumes marked
  `DeleteOnTermination`. DescribeVolumes shows each volume's
  attachments (ec2-compatible-api task 13, fourth part). The calls are
  built with the instance calls and reach `ec2_node` when instances are
  wired in.
