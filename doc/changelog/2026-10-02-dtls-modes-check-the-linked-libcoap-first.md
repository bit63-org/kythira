- **DTLS modes check the linked libcoap first** (Requirement 7.2). A libcoap
  without DTLS, or without the configured credential type, now fails at
  construction with `coap_unsupported_security_mode_error`, where it used to
  fail every handshake instead.
