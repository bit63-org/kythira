- **Proxygen HTTP transport — CI-verified everything the entry above
  described as "written and reviewed but not compiled or run."**
  [PR #117](https://github.com/bit63-org/kythira/pull/117) ran green across
  all four `Build & Test` legs (g++-13/clang++-18 × x64/arm64) plus
  `Coverage (clang++-18)`, on real GitHub Actions runners (unlike the
  session that wrote the code, GitHub Actions runners have normal internet
  access, so the earlier `vcpkg install` blocker didn't apply there).
  - **Two real bugs found and fixed by that first real compile**, neither
    caught by hand review: `kythira::Future<T>::thenTry`'s two
    non-flattening overloads (`include/raft/future.hpp`) didn't mark their
    wrapping closures `mutable`, breaking on the first-ever call site in
    this project's history to pass them a mutable callback (Property 12's
    new escape hatch, `send_rpc_generic_bridge`'s trailing `.thenTry()`) —
    fixed to match the adjacent flattening overloads, which already did
    this correctly, and confirmed no other call site anywhere in this
    codebase had ever hit the gap. And `temp_mtls_material` (the new
    mutual-TLS test's self-signed CA/leaf-cert generator,
    `tests/proxygen_transport_test.cpp`) produced a client leaf certificate
    with zero X.509v3 extensions, which a real TLS handshake rejected with
    a "bad certificate" alert — fixed by adding proper
    `basicConstraints`/`keyUsage`/`extendedKeyUsage` to both leaf certs,
    verified locally via `openssl verify` before the fix was even pushed.
  - **The two new benchmark scenarios are now measured**, via a temporary
    CI step added, run once, and reverted (this benchmark's CTest entry
    carries the `performance`/`slow` labels specifically so it's excluded
    from every normal CI run — there was no other way to capture real
    numbers short of a working local build). Result: no measurable
    fast-path advantage over the generic bridge at either the small
    RequestVote body (9,089 vs. 8,996 ops/sec) or the 1 MiB
    `install_snapshot` body (52 vs. 53 ops/sec) on this run — a genuine,
    reported-as-is result, not a fabricated one, with an honest
    interpretation in `doc/http_transport_performance_comparison.md` of
    why that's plausible rather than a sign the fast path doesn't work.
  - Still open: a ThreadSanitizer run/preset (no precedent for any
    transport in this project) and confirming the generic-bridge test
    coverage under `KYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec`/`=boost`
    specifically (this project's CI has no future-backend axis for any
    feature yet). See `.kiro/specs/proxygen-http-transport/tasks.md`'s
    "Known Follow-ups".
