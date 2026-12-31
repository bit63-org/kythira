- **Boost.Beast HTTP transport: closed out the remaining 3 tasks** —
  `.kiro/specs/boost-beast-http-transport/` now stands at 18/18. See that
  spec's `tasks.md` for the full per-task writeup; summary below.
  - **Cross-transport equivalence test** (`tests/beast_cross_transport_equivalence_test.cpp`,
    Task 15/Property 9) — `cpp_httplib_client`/`server` and
    `boost_beast_client`/`server`, run through different `Types` bundles
    that share the same `serializer_type`, against the identical
    RequestVote/AppendEntries/InstallSnapshot request values, assert
    field-for-field equivalent responses. Kept alongside PR #117's own
    three-way `three_way_http_transport_equivalence_test.cpp` (which
    independently closed the same task) rather than deleted: it confirmed a
    genuine, pre-existing asymmetry the three-way test's own design doesn't
    happen to surface — `http_transport_impl.hpp`'s
    `make_future_with_exception` slices `http_client_error`/
    `http_server_error` down to plain `std::exception` before an async
    failure ever reaches a catch block (a `std::make_exception_ptr(e)` call
    where `e`'s *static* type is `const std::exception&`) — a real, separate
    bug this spec's Non-Goals rule out fixing here, so the new test works
    around it rather than papering over it.
  - **Malformed-request handling** (Task 13) — `boost_beast_server_config::
    max_request_body_size` was a validated-but-unenforced config field:
    `async_read_kf` read into a bare `beast_http::request<string_body>&`,
    whose default body limit is Beast's own internal one, not the
    configured value. `server_session::read_loop` now reads through a
    `beast_http::request_parser<string_body>` with `.body_limit()` set
    instead (a new `async_read_kf` overload taking a `parser`), responding
    413 when exceeded. New tests cover oversized bodies and a truncated-
    request regression for the accept loop's own resilience.
  - **Mutual TLS test coverage** (Task 13) — `require_client_cert` was
    already fully implemented both server- and client-side; only the test
    (`mutual_tls_client_certificate_enforcement`) was missing.
  - `tests/beast_transport_test.cpp` was split one-file-per-concern
    (`beast_client_test.cpp`/`beast_server_test.cpp`/
    `beast_integration_test.cpp`/`beast_ssl_test.cpp`), matching the layout
    the rest of this project's test suite already uses.
