- **Implemented `.kiro/specs/boost-future-backend/` end to end — the third
  `Future`/`Promise`/`Try`/`Executor` backend, `boost::thread`-based,
  alongside Folly (default) and `stdexec`.** `include/raft/future_boost.hpp`
  (~1000 lines, `namespace kythira::boost_backend`, guarded behind
  `KYTHIRA_HAS_BOOST_FUTURE`): `Try<T>`/`SemiPromise<T>`/`Promise<T>` direct
  wraps of `boost::promise<T>` (push-model like Folly, no hand-rolled
  bridge needed unlike `stdexec`'s pull model); `Future<T>` with
  `thenValue`/`thenError`/`ensure`/`via`/`delay`/`within`; a Meyers-singleton
  `timer_service` (one shared `boost::asio::io_context` + background
  thread) backing `delay`/`within`, since Boost.Thread has no built-in timed
  continuation; `FutureFactory`; `FutureCollector` with `collectAll`
  (`boost::when_all`), `collectAny`/`collectAnyWithoutException`
  (`boost::when_any` plus a shrinking-pool retry loop for the
  without-exception variant), and `collectN` (same shrinking-pool shape,
  Folly-matching semantics — first N to complete regardless of success,
  not N successes). Wired into `KYTHIRA_DEFAULT_FUTURE_BACKEND=boost` and
  `include/raft/future_default.hpp` alongside the existing `folly`/`stdexec`
  options; no existing production call site converted, Folly stays default.
  Two new property-test binaries (`boost_future_concept_compliance_property_test`,
  `boost_future_continuation_and_collector_property_test`, 31 cases total)
  plus a `boost-backend/migration_guide_example.cpp` comparison example,
  gated on the same `KYTHIRA_BUILD_BOOST_FUTURE_BACKEND`/
  `KYTHIRA_DEFAULT_FUTURE_BACKEND=boost` condition throughout.
  `tests/backend_non_interference_compile_fail_test.cpp` extended with
  boost-vs-Folly and boost-vs-`stdexec` non-interference checks and, in the
  process, converted from `stdexec_FOUND`-gated to unconditional (Folly is
  always present; `future_stdexec.hpp`/`future_boost.hpp` are both safe
  no-op headers when their backend isn't enabled, so the file's own
  internal `#ifdef` guards now do the gating instead of the CMake
  registration) so it validates whichever subset of backends is actually
  active in any given configuration.
  A pre-implementation spike (throwaway compiles against the real vendored
  Boost 1.89.0 headers, not documentation) found two real corrections to
  the spec's original design: `BOOST_THREAD_PROVIDES_EXECUTORS` is gated on
  `BOOST_THREAD_VERSION>=5`, not `>=4` as first read from source — fixed by
  defining it explicitly rather than relying on auto-definition; and
  `boost::exception_ptr` is a distinct type from `std::exception_ptr` whose
  *implicit* converting constructor compiles cleanly but silently rethrows
  a `clone_impl<std::exception_ptr>` wrapper instead of the original
  exception on `get()` — fixed with genuine catch-and-rethrow bridge
  functions used at every exception boundary, verified end-to-end to
  preserve the original exception's concrete type and message. A third
  finding surfaced while writing the non-interference test: unlike Folly's
  and `stdexec`'s `via()` (each fixed to one concrete executor type),
  `boost_backend::Future::via()` is deliberately templated on the executor
  type (Boost.Thread's own concrete executors, e.g. `basic_thread_pool`,
  don't share a common base), which makes a `static_assert(!requires{...})`
  -style cross-backend check vacuously pass for `via()` specifically — not
  a real interference bug, just undetectable through that particular SFINAE
  idiom, so those specific checks were omitted with an explanatory comment
  rather than kept as a false-negative test. All new/extended targets
  verified via the real CMake/CTest build in three configurations: boost
  backend enabled (with stdexec also available), and Folly-only (both
  optional backends disabled) for the now-unconditional non-interference
  test specifically.
