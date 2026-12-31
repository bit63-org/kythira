- **The core HTTPS server and mTLS client compile once.**
  `https::server::start`/`serve` and `mtls::client::attempt_request`/`open`
  are now defined in `src/beast_https_server.cpp` and
  `src/mtls_https_client.cpp` (library `kythira_https`, carried by
  `network_simulator` and `kythira_core_headers`), so the Beast and Asio
  operations behind them no longer compile in each of the ~77 translation
  units that run a server or send a request. Locally on g++-14 -O3:
  `layer_identity_test` 101 to 17 s, `kinesis_gateway_test` 179 to 88 s,
  `sns_node/main.cpp` 184 to 101 s. The library is built with nghttp2
  whenever the build has it, so `kythira_node`, which links both the
  Kinesis module (HTTP/2) and modules built without it, no longer carries
  two different inline definitions of the server
  (`.kiro/specs/heavy-translation-unit-split/` task 8 follow-up).
