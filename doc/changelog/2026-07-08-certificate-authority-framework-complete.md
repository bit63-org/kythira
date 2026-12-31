- **Certificate Authority framework complete**: all 35 tasks of
  `.kiro/specs/certificate-authority/` implemented, built, and tested. In-process
  `certificate_authority` (root CA generation, leaf issuance, revocation/CRL,
  `from_existing()` round-trip), `temp_cert_files` RAII helper, and
  `ca_service` CLI (`cmd/ca_service/`) for both oneshot Docker/Podman-volume
  provisioning and a long-running `--serve` HTTP API mode
  (`local`/`aws-acm-pca` providers, bearer-token auth, `/v1/certificates`,
  `/v1/certificates/renew`, `/v1/certificates/revoke`, `/v1/crl`,
  `/v1/root-ca`).
