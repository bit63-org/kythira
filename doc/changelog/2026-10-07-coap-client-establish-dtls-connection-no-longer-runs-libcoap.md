- **`coap_client::establish_dtls_connection()` no longer runs libcoap on
  two threads at once.** It pumped `coap_io_process()` itself, and created,
  polled, pinged and released its session, all without `_mutex`, while the
  client's `_io_thread` was running `coap_io_process()` on the same context.
  ThreadSanitizer over a TSan-built libcoap 4.3.5 reports 27 races in one
  run of `coap_dtls_connection_establishment_property_test`, among them
  unsynchronised session reference counts and a free. In CI that test
  crashed its first attempt in 13 of about 638 jobs (2026-10-06..07): 11
  memory access violations at a connection attempt and 2 SIGABRTs. The
  function now makes every libcoap call under `_mutex` and sleeps outside
  it, leaving the I/O to `_io_thread`, as `complete_dtls_handshake()`
  already did. The constructor also holds `_mutex` around
  `setup_dtls_context()`, whose context setters raced the already-running
  `_io_thread`, and both client and server call `coap_startup()` once per
  process before creating a context, which nothing did before. The same
  run now reports 0 races, and the test is off the retry allowlist.
