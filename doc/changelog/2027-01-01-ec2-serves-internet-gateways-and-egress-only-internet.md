- **EC2 serves internet gateways and egress-only internet gateways.**
  The second part of EC2 task 17a: `CreateInternetGateway`,
  `DeleteInternetGateway`, `AttachInternetGateway`,
  `DetachInternetGateway`, `DescribeInternetGateways` and the three
  egress-only gateway operations now answer as EC2 does, and
  `CreateRoute` / `ReplaceRoute` take `GatewayId` and
  `EgressOnlyInternetGatewayId`. Internet gateways are kept in a new
  regional edge group (held in process by a single `ec2_node`), which
  will also hold public addresses and NAT gateways. An account may hold
  5 internet gateways a region. Instances have no public addresses yet,
  so traffic cannot reach the internet through a gateway until Elastic
  IPs and NAT gateways land.
