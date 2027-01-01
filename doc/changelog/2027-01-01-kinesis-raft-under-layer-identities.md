- **Kinesis Raft RPC runs under layer identities, certificates reload,
  and identities can be revoked.** With `KINESIS_LAYER_CLUSTER`,
  `kinesis_gateway_node`'s Raft listener and client speak mutual TLS
  with the node's layer certificate and accept only the data node a
  request names as its sender, so a gateway or front end certificate
  from the same CA is no Raft member. `KYTHIRA_PEERS` must then name
  `https://` URLs, and `KYTHIRA_ALLOW_PLAINTEXT_RAFT` is no longer
  needed off loopback. Every listener picks up a replaced
  `KINESIS_TLS_CERT`/`KINESIS_TLS_KEY` within `KINESIS_TLS_RELOAD_MS`
  (30 s by default) without a restart, and `KINESIS_LAYER_CRL` names
  PEM CRLs, signed by `KINESIS_PEER_CA`, whose serials no listener or
  Raft client accepts. Closes kinesis-independent-layers task 3.
