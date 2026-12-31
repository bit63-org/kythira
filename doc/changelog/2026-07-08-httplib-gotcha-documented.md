- **httplib gotcha documented**: `SSLClient::enable_server_certificate_verification(false)`
  disables cpp-httplib's *entire* verification block, including any custom
  `server_certificate_verifier_` callback — not just the default chain check.
  `ca_bootstrap_client.hpp` deliberately never calls it, relying solely on
  the callback's explicit `CertificateAccepted`/`CertificateRejected` return.
