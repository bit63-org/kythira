- **Fingerprint-pinned bootstrap** (`include/raft/ca_bootstrap_client.hpp`):
  `fetch_trusted_root()` lets a fresh instance, given only an out-of-band
  SHA-256 root fingerprint and bearer token, establish first-contact trust
  in a `ca_service`/`ca_cluster_node` TLS listener without any prior
  certificate chain to verify against — `--print-root-fingerprint` prints
  the operator-distributable fingerprint.
