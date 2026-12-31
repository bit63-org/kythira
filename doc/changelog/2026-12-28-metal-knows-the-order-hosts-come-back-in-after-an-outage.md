- **Metal knows the order hosts come back in after an outage.** Each
  host now has a cold-start tier, a power domain (its own or its
  rack's) and an inrush in watts, and power domains have a budget and
  a number of hosts per slot (4 by default). The registry gives every
  host a power-on slot within its domain and tier so that no slot holds
  more hosts or watts than allowed, and from that a power-on policy:
  wait 0, 60, 180 or 300 s by tier, plus 5 s per slot, plus up to 2 s
  of jitter. `DescribeHosts` shows each host's slot, its policy and
  what its BMC last reported; `SetHostPowerOn`, `PutPowerDomain` and
  `DescribePowerDomains` are new. Pushing the policies to BMCs and helm
  comes next (az-cold-start task 2a).
