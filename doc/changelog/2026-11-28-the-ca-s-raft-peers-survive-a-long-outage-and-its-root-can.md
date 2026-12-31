- **The CA's Raft peers survive a long outage, and its root can stay
  offline.** With `--ca-hierarchy`, `ca_cluster_node` peers enroll as
  400-day bootstrap identities from the bootstrap intermediate, renewed
  with a third of their life left, and present that intermediate with
  their certificate; RPC TLS now verifies a peer through the chain it
  sends. A member that was off for up to 400 days rejoins with no help
  from the root. The root's key is then needed only for intermediate
  renewals and its own CRL, so it can live on a detached PKCS#11 token:
  the cluster keeps signing from the intermediates while it is away and
  reminds the operator when one is due. The procedure is in
  `docker/ca_cluster_node/README.md`.
