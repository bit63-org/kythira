- **Certificate serials up to 20 octets.** `certificate_serial` carries
  RFC 5280 serials through the CA, its Raft ledger, the CRL, both revoke
  endpoints and the ACM PCA, GCP CAS, OCI and ACME providers, so a CA
  that issues wide serials can be revoked by them. Ledger entries and
  snapshots are unchanged for serials that fit 64 bits. Revoke requests
  keep `"serial"` with its old meaning and add `"serial_hex"` for any
  width; issue and renew responses report `"serial_hex"`. C++ callers of
  `pem_material::serial`, `mark_revoked_externally` and the ACM/OCI
  `revoke` now pass a `certificate_serial`. Spec task 7.2.
