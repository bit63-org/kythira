- **EC2 serves public NAT gateways.** The fourth part of EC2 task 17a:
  `CreateNatGateway`, `DeleteNatGateway` and `DescribeNatGateways` now
  answer as EC2 does, and `CreateRoute` / `ReplaceRoute` take
  `NatGatewayId`. A NAT gateway takes an Elastic IP and gets a
  requester-managed network interface in its subnet. In a VPC without
  an internet gateway it is made `failed` with `Gateway.NotAttached`,
  as EC2 shows it. A deleted gateway stays visible for an hour, and
  routes to it read `blackhole`. An account may run 5 NAT gateways in
  each zone. Servers are told about each NAT gateway but get no port
  blocks yet, so a NAT gateway translates no traffic until the edge
  group grants them. Private NAT gateways stay unsupported.
