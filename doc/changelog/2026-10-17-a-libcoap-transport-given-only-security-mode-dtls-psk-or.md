- **A libcoap transport given only `security.mode = dtls_psk` (or
  `dtls_pki`, `dtls_rpk`) no longer runs in the clear.** The libcoap
  backend decided between a DTLS and a plaintext endpoint, and between a
  DTLS and a plaintext client session, from the legacy `enable_dtls` flag
  alone. A config that set the mode but not the flag loaded its
  credentials and then served and sent plain CoAP, with no error. Two
  libcoap nodes configured that way still talked to each other, so no
  test noticed; cantcoap and libnyoci, which key on the mode, could not
  reach them. Both libcoap constructors now turn `enable_dtls` on for
  those modes. Found by the new DTLS interop cases below.
