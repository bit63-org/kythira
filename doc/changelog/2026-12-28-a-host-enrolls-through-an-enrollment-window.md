- **A host enrolls through an enrollment window.** A host with no TPM
  the operator opened a window for, or an antikythera host whose helm
  keeps its keys in software, now enrolls with only a CSR, sent from one
  of its registered MACs to `POST /v1/enroll/window` on its boot node.
  The boot node relays it to the data layer like the TPM calls. By
  default the operator must first confirm the key fingerprint the host
  shows on its console (`ConfirmEnrollmentWindow`), so a machine that
  only claims the MAC gets nothing. `OpenEnrollmentWindow` with
  `ConfirmFingerprint: false` turns that off for one window. The window
  is used up, and the certificate's trust is `window` or
  `hosted_software`. Such a host renews over mutual TLS at
  `/kythira-metal/v1/host/renew/window`, only for the key its current
  certificate holds (metal-host-lifecycle task 21b).
