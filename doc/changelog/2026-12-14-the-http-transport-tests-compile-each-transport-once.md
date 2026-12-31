- **The HTTP transport tests compile each transport once.** Ten pooled
  Beast and Proxygen tests, `three_way_http_transport_equivalence_test`
  among them, each instantiated the same Beast, Proxygen and cpp-httplib
  client and server. Those now come from `tests/support/` bundles declared
  `extern template` and built once in
  `kythira_test_{httplib,beast,proxygen}_instantiations`; locally on
  clang++-18 three of the tests went from 361 s to 124 s of compile,
  against 158 s once for the shared objects (task 5).
