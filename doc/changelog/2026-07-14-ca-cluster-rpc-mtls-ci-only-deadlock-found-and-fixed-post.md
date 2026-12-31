- **ca-cluster-rpc-mtls: CI-only deadlock found and fixed post-merge**:
  the PR above passed every local/sandbox test run, merged, and then
  failed `ca_cluster_node_rpc_tls_test` reliably (3/3 retries, both
  compilers) on GitHub Actions' shared runners specifically. Root cause:
  the leader's own `fetch_root_cert_pem()` is an in-process read, so it
  could widen-then-acquire-then-switch its presented RPC identity within
  the same maintenance tick the CA root committed on — before any
  follower's maintenance thread had a real chance to widen its own trust
  policy (which needs an HTTP round trip to the leader's `/v1/root-ca`,
  itself gated on a quorum-confirmed `read_state()`). Once the leader
  switched, every follower started rejecting its traffic, which broke the
  very read-index heartbeats `/v1/root-ca` needed to keep answering — a
  genuine circular deadlock, not a race that resolves given more time.
  Fixed with a 3-second grace period (`k_identity_acquire_grace`) between
  a node first observing the CA root and that node switching its
  presented identity, giving every already-alive peer's widen step a real
  window while RPC is still universally on the old, mutually-trusted
  bootstrap credential. Verified locally under `taskset`-constrained CPU
  plus background load in addition to the unconstrained runs, then
  confirmed clean on CI. Landed as a separate commit
  (`fix(ca-cluster-node): delay RPC-TLS identity switch until peers can
  widen`) on the same PR.
