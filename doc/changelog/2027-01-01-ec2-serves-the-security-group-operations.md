- **EC2 serves the security group operations.** The second part of EC2
  task 17b: `CreateSecurityGroup`, `DeleteSecurityGroup`,
  `DescribeSecurityGroups`, `DescribeSecurityGroupRules`, authorize and
  revoke in both directions, `ModifySecurityGroupRules`, the rule
  description updates and `ModifyNetworkInterfaceAttribute` now answer
  as EC2 does, and `CreateNetworkInterface` takes `SecurityGroupId.N`
  and `ConnectionTrackingSpecification`. An account may hold 2,500
  groups a region. Prefix lists, group peers in other accounts and tags
  on rules answer `UnsupportedOperation`. The rules are kept but not yet
  enforced on servers: the `SecurityPolicy` frames come next.
