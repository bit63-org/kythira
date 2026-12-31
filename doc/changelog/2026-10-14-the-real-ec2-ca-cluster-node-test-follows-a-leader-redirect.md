- **The real-EC2 ca-cluster-node test follows a leader redirect when
  issuing.** On October 14 run 38567059904 failed with `issuing
  failover-during failed: 308`: leadership moved between finding the
  leader and posting the CSR, and the test treated the redirect as a final
  answer. Issuance now follows the 308 to the node its `Location` names.
  Ledger probes still do not, because each one must read a specific
  node's ledger.
