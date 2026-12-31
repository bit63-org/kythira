- **An operator can lower one metal host's storage link minimum to the
  1 GbE floor.** `UpdateHost` takes `StorageLinkMbps`, which replaces the
  host's role and service VM link minimums at its next checks (0 returns
  to them), and `DescribeHosts` now shows it and the host's last
  self-check report under `Checks` (metal-host-lifecycle task 9b-2).
