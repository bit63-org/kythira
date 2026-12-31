- **Revocation, `cn_validator` and ACE-OAuth now work on the libnyoci and
  cantcoap CoAP backends** (vulnerability audit M16, parity audit C2/C3). A
  node with `revocation.enabled` on either alternate backend used to accept
  a peer whose certificate was on the CRL, libnyoci ignored `cn_validator`
  outright, and an ACE-configured node crashed construction with
  `std::bad_variant_access` or silently kept stale static keys. All three
  backends now share `coap_revocation::check()`, the new
  `resolve_ace_bootstrap()` and `validate_pki_peer_policy()`.
