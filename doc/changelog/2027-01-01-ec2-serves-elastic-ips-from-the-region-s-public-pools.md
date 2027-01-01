- **EC2 serves Elastic IPs from the region's public pools.** The third
  part of EC2 task 17a: `AllocateAddress`, `AssociateAddress`,
  `DisassociateAddress`, `ReleaseAddress` and `DescribeAddresses` now
  answer as EC2 does. Addresses come from public IPv4 pools set in the
  region's configuration (`_public_ipv4_pools`). Without a pool,
  `AllocateAddress` answers `AddressLimitExceeded`. An account may hold
  5 addresses a region. An address can only be associated in a VPC
  that has an internet gateway. While it is associated, it cannot be
  released and the gateway cannot be detached. Deleting a network
  interface frees its addresses, and `DescribeNetworkInterfaces` shows
  them. Edge servers do not carry the addresses yet, so traffic to one
  goes nowhere until the edge table reaches them.
