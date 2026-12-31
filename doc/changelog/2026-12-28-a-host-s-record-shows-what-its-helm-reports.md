- **A host's record shows what its helm reports.** For each antikythera
  host, the leader reads what helm reported through the EC2 module at
  most once a minute and records it when it changes: helm's profile,
  where it keeps its keys, how many service VMs hull runs, the socket
  split, and each service VM's state and restarts. `DescribeHosts`
  shows it as `Helm`, with `Faults` where it disagrees with the record
  (a different key custody, a service VM missing or not running, a
  socket split hull refused). Each change is an event in the host's
  history (metal-host-lifecycle task 16c-2).
