- **EC2 keeps internet gateways and their routes in each VPC.** The
  first part of EC2 task 17a: a VPC's network group now holds its
  attached internet gateway and its egress-only gateway, routes can
  target either, and such a route reads `blackhole` while its gateway
  is gone. Both gateways and their routes go to servers in `VpcConfig`
  version 3. The gateway operations themselves come with the regional
  edge group in a later change; nothing new is served yet.
