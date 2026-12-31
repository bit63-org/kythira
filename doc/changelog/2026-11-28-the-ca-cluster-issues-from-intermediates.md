- **The CA cluster issues from intermediates.** With `--ca-hierarchy`,
  `ca_cluster_node` bootstraps a 20-year root and its leader keeps a
  one-year online intermediate and a five-year bootstrap intermediate in
  the replicated CA state, issuing and renewing each from the root ahead
  of expiry. Ordinary certificates now come from the online intermediate
  and `"profile": "bootstrap"` certificates (400 days, bootstrap policy)
  from the bootstrap intermediate; renewal keeps the issuer kind, and each
  intermediate has its own CRL. The cluster never falls back to signing
  ordinary certificates with the root while the flag is on. Raft peer
  certificates stay on the root until the root moves offline, the next
  step of `.kiro/specs/az-cold-start/` task 8. See
  `docker/ca_cluster_node/README.md`.
