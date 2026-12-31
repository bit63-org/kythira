- **A metal host with no BMC waits for its operator.** For a `manual`
  host, each power step is an operator task ("power on host 7, or power
  cycle it if it is on, and choose network boot"), shown by
  `DescribeHosts` as `PowerTask` and finished by the new
  `ConfirmPowerTask` call, with no deadline unless one is configured
  (metal-host-lifecycle task 10c).
