- **A metal host's self-check report travels signed by the host.** The
  host posts its report to its boot node's `POST /v1/checks`, signed with
  its TPM-held TLS key, and the boot node relays it unchanged to the data
  layer, which takes it only when the host's certificate chains to the
  hosts' CA (`KYTHIRA_METAL_HOST_CA`), names the host, carries the serial
  on its record, and the signature covers the exact bytes received. A
  boot node relays only its own hosts' reports and cannot make or change
  one (metal-host-lifecycle task 9b-1).
