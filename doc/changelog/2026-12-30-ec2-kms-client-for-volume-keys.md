- **The EC2 module has a KMS client for its volume keys.** Each EBS
  volume lineage's key is made in the EC2 service's own account with a
  policy that admits only EC2, so tenants never see, disable or delete
  it; a tenant `KmsKeyId` is reached through a grant made with the
  calling principal's own rights. Core's KMS HTTPS client can now sign a
  service's own calls (`call_as_self`), without the forwarding headers
  (ec2-compatible-api task 12a-3a). `ec2_node` uses it once it hosts
  volume groups (12a-3b).
