- **Proxygen HTTP transport — closed the remaining test-coverage and
  benchmark gaps flagged by the July 29, 2026 reconciliation of
  `.kiro/specs/proxygen-http-transport/tasks.md`** (that reconciliation
  itself has no separate changelog entry; see that file's own "Last
  Updated" history). Everything below is written and reviewed but **not
  compiled or run** — this session's environment could not obtain a
  working `vcpkg install` (a from-scratch bootstrap failed downloading
  `zlib`, a transitive `proxygen` dependency, from its upstream GitHub
  release archive with a 403 traced to this environment's GitHub access
  being scoped to this repository specifically, not a transient network
  error — confirmed via the proxy's own structured error response). See
  `.kiro/specs/proxygen-http-transport/tasks.md`'s "Known Follow-ups" for
  the full accounting; this entry is the short version.
  - **Property 12's forced-generic-bridge escape hatch**: `proxygen_client::send_rpc`'s
    generic-bridge branch is now a standalone method,
    `send_rpc_generic_bridge`, reachable unconditionally via a new public,
    explicitly test-only `send_rpc_via_generic_bridge_for_test` — the only
    way to exercise the generic bridge at all when the project's future
    backend is Folly, since `send_rpc`'s own `if constexpr` dispatch would
    otherwise always select the fast path.
  - **Test coverage added**: mutual TLS (a self-contained CA plus
    server/client leaf certs generated via the `openssl` CLI, no new test
    dependency), whole-RPC timeout enforcement against a raw-socket
    listener that accepts a connection and never responds, concurrent RPCs
    to the *same* target node (not just different ones), and the forced
    generic bridge producing identical results to the Folly fast path for
    the same RPC. The existing Folly-fast-path-taken test's assertion was
    also generalized (computed from `Types`'s own `future_template` member
    type, the same condition `send_rpc`'s dispatch itself uses) so the same
    test is correct whether the surrounding project is built with
    `KYTHIRA_DEFAULT_FUTURE_BACKEND=folly`, `=stdexec`, or `=boost`, instead
    of needing a second, backend-specific test.
  - **Three-way cross-transport equivalence test**
    (`tests/three_way_http_transport_equivalence_test.cpp`), built jointly
    with `.kiro/specs/boost-beast-http-transport/`'s own long-open Task 15
    (a two-way cpp-httplib-vs-Beast equivalence test that spec had never
    built, and that this spec's own Task 14 was blocked on) — one test file
    now satisfies both specs' equivalence requirements, extended to all
    three transports rather than duplicated as two separate two-way and
    three-way tests.
  - **Two new benchmark scenarios** in
    `examples/raft/http_transport_comparison_benchmark.cpp`: Proxygen's
    generic bridge vs. its Folly fast path for the same small RPC, and the
    same comparison at a 1 MiB `install_snapshot`-sized body (the concrete
    measurement Requirement 17.3 asked for to turn the zero-copy
    `folly::IOBuf` claim into a measured result instead of an unmeasured
    architectural expectation) — `doc/http_transport_performance_comparison.md`
    documents both scenarios as implemented-but-unmeasured rather than
    presenting invented numbers, per that document's own established
    "measure or label unmeasured" rule.
  - **Not attempted**: a ThreadSanitizer run/CMake preset (this project
    still has no such preset for *any* transport, and this session had no
    working build to validate a new one against).
