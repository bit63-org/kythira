- **A metal boot node can run apart from the data layer.** A
  `metal_node` with `KYTHIRA_METAL_ROLES=boot` holds no registry: it
  dials the data members' boot uplink over mutual TLS
  (`KYTHIRA_METAL_UPLINK_URLS`), takes its snapshot from there, seals each
  new one to disk as its last copy, serves the boot surface on the LAN
  (`KYTHIRA_METAL_BOOT_PORT`), and drives its hosts' power steps over the
  same uplink, which refuses a report about another boot node's host.
  Data members serve the uplink when `KYTHIRA_METAL_UPLINK_PORT` is set;
  a follower answers 307 naming the leader's uplink. The core HTTPS
  server now reports each verified client certificate's public-key
  SHA-256 (`request_context::client_key_sha256_hex`), which is how the
  uplink knows a boot node (metal-host-lifecycle task 5b-2a).
