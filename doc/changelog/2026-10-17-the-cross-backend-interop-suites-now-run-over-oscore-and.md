- **The cross-backend interop suites now run over OSCORE and EDHOC.**
  Every client and server pair runs with a static OSCORE context, and the
  cantcoap and libnyoci pairs also run with an OSCORE context derived by
  EDHOC over `/.well-known/edhoc`. libcoap is left out of the EDHOC cases
  because it runs EDHOC outside CoAP, through `edhoc_transport_factory`.
  These cases found both fixes above.
