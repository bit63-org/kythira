- **khold answers metal's drains.** The khold controller library now
  speaks khold's half of metal's host link (`host_link.hpp`, khold task
  33): `join` waits for the host's node to report, `refresh` cordons
  every host that is not `in_service` and takes its rack, spine and
  power domain for placement, `drain` asks once and then polls until the
  server is empty, and `absence` says whether a host may reboot with its
  data kept. A drain is refused when a replica has no server left that
  could take it; a forced drain declares the server lost and lists what
  it left degraded. A host metal declared lost comes back only once no
  layout names it. The EC2 module that runs the controller in
  production (khold task 21) is still to come.
