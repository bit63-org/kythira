- **The CA library issues intermediates and bootstrap identity
  certificates.** `certificate_authority` can now issue a subordinate CA
  (`issue_intermediate`, or `sign_intermediate_csr` for a key it never
  sees), run as one (`from_existing` and `from_external` take an issuer
  chain, and every chain it hands out runs up to the root), and put
  certificate policies on what it signs. `raft/bootstrap_identity.hpp`
  holds the AZ cold-start hierarchy: a 20-year offline root, a one-year
  online intermediate renewed with three months left, and a five-year
  bootstrap intermediate whose 400-day identity certificates carry a
  bootstrap policy. `accepted_on()` keeps those certificates to the
  bootstrap tier's Raft, unseal and CA traffic. Those certificates let the
  CA's own Raft group form a quorum after an outage longer than its
  short-lived certificates, without accepting an expired one. See
  `.kiro/specs/az-cold-start/` Requirements 3.4 and 9.4. The CA cluster
  wiring follows.
