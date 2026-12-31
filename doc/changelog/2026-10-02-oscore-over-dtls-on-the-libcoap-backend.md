- **OSCORE over DTLS on the libcoap backend** (coap-transport-security
  Requirement 4.2, tasks 6 and 14, which were ticked without it).
  `security.oscore_dtls` layers OSCORE inside a DTLS-PSK or DTLS-PKI session,
  and new tests run both combinations end to end, through the provider and
  through `coap_client`/`coap_server`.
