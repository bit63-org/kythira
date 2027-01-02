- **khold's controller waits for the fleet after a zone outage.** A
  controller starting on a new leader while most storage servers are
  still booting saw their groups' leaders hold them lagging, and after
  the resync window would have rebuilt their replicas onto the few
  servers that came back first. It now enters recovery mode when more
  than 5 % of the servers in service have no link (in ec2_node: not
  seen by the server group in the last minute), or for a drill. While
  it holds, no replica is replaced for a failed store, a lag, a drain or
  a full drive; the operator's declared-lost servers and explicit moves
  still go ahead. It ends once 95 % of the servers have reported, after
  30 minutes, or on request, lists the servers still silent, and
  restarts the lag clocks so those are replaced a resync window later,
  within each server's rebuild allowance, not all at once. ec2_node
  logs its entries and exits and exports `khold_recovery_*` metrics.
