- **cantcoap and libnyoci are now built and tested on arm64.** The
  Alternate CoAP Backends CI job gained a leg on a native arm64 runner,
  which builds both overlay ports for `arm64-linux` and runs all 72
  `coap_*` tests. It passed on its first run, with no arm64-specific fix.
  The x64 leg is still the required check.
