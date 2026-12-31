- **ca-cluster-rpc-mtls: coverage-ratchet CMake gating bug found and
  fixed**: `tls_tcp_rpc_unit_test`/`tls_tcp_rpc_integration_test` were
  accidentally registered inside `tests/CMakeLists.txt`'s
  `if(TARGET ca_service)` block, which — unlike their actual dependency
  (`certificate_authority` only) — is unavailable under coverage builds
  (`ENABLE_COVERAGE` disables `cmd/ca_service`/`cmd/ca_cluster_node`
  entirely), so neither test binary, and none of `tls_tcp_rpc.hpp`'s
  coverage, was ever measured. Moved both out to be gated only by the
  enclosing `if(TARGET certificate_authority)`. Once actually measured,
  `reload_identity()`/`reload_trust_policy()`/`is_running()` (needed for
  live cutover, but not exercised by the round-trip-shaped tests written
  first) and the new `record_rpc_tls_ready` state-machine command turned
  up as genuine, unrelated-to-this-fix coverage gaps — closed with a
  dedicated reload test, an append_entries/install_snapshot round trip
  (previously only request_vote was exercised), and a
  `record_rpc_tls_ready`/`rpc_tls_ready_node_ids()` unit test. Coverage
  floor raised 88.92% → 88.95%.
