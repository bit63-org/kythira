- **The EC2 module can power a host through its helm.** A `host_power`
  order now goes through a server's outbox like any command: it takes
  the next sequence number, the controller key signs it as a
  `HostPower` frame, and the fleet sends it in order with the
  envelopes, so helm runs each order once. The server record keeps
  helm's hardware identity (key custody, service VMs, socket split),
  each service VM's newest state and the last 64 drive sanitize
  results. A new relay (`POST /kythira-ec2/v1/helm`) is what metal's
  `helm` driver will call to power a host, run `SERVICE_VM` commands
  and read those reports. It is a library for now: `ec2_node`'s data
  layer hosts no server groups yet (metal-host-lifecycle task 16b).
