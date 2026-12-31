- **An S3 service VM enrolls with metal.** A storage host's hull image
  now records the PCR 13 that its helm disk slot's extra files leave
  (`PutImage` `Pcr13`). An S3 service VM on that host enrolls through
  the same calls as a host, once the host has enrolled in the current
  boot. Its quote is checked against the host's PCRs plus that PCR 13.
  It then renews under its own certificate, which names the host and
  the service. Its credentials are kept beside the host's and never
  replace them, so a bad quote refuses the VM and leaves the host
  alone. They are cleared when the host boots again and revoked with
  the host's on a wipe (metal-host-lifecycle task 7c-1).
