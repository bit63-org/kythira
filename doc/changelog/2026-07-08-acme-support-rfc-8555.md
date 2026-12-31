- **ACME support (RFC 8555)**: `acme_test_server` (self-contained mock CA,
  `tests/acme_test_server.hpp`) and `acme_certificate_provider`
  (`include/raft/acme_certificate_provider.hpp`) — full JWS-signed order
  lifecycle, http-01 and dns-01 (RFC 2136 UPDATE) challenges, RFC 8738
  `"ip"`-typed identifiers, per-identifier challenge-type dispatch
  (`acme_identifier::classify()`/`challenge_for()` — IP identifiers always
  use http-01 regardless of configured challenge type), and `.local` (mDNS)
  challenge validation via ordinary `getaddrinfo()` with a distinguishable
  `mdnsResolverUnavailable` error when the validating host has no mDNS
  resolver configured (nsswitch.conf-based capability probe with a
  test-only override).
