- **EC2 keeps security groups in each VPC's network group.** The first
  part of EC2 task 17b: every new VPC gets its `default` group in the
  same commit, groups and their rules follow EC2's validation, normal
  form and errors (duplicates, quotas, group peers only within the VPC,
  deletion refused while a group is used), interfaces join the default
  group when made without one, and each VPC keeps one security policy
  version. Every server's `SecurityPolicy` frame is checked against
  antikythera's bounds before a change commits. The EC2 operations that
  use this model come in the next change; nothing is served yet.
