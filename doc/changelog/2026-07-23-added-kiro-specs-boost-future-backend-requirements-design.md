- **Added `.kiro/specs/boost-future-backend/` (requirements/design/tasks,
  spec only — no implementation yet).** Plans a third `kythira::Future`/
  `Promise`/`Try`/`Executor` implementation backed by `boost::thread`'s
  extended future API (`then()`/`when_all`/`when_any`, gated behind
  `BOOST_THREAD_VERSION>=4`), alongside the existing Folly (default) and
  `stdexec` backends. `boost-thread`/`boost-asio` are already required
  dependencies of this project for unrelated reasons and are not currently
  used for `boost::future`/`boost::promise` at all. Follows
  `.kiro/specs/stdexec-future-backend/`'s exact structural precedent, but
  is structurally simpler in one specific way documented up front:
  `boost::promise::set_value()`/`set_exception()` are already push-model
  (the same shape as `folly::Promise`), so — unlike `stdexec`'s pull model
  — no hand-rolled single-shot-channel bridge is needed; `Promise<T>` is a
  near-direct wrap. The real new risks are different in kind:
  `BOOST_THREAD_VERSION` is a project-wide ABI hazard if two translation
  units disagree (solved by making it one `INTERFACE` compile definition,
  mirroring how `KYTHIRA_HAS_STDEXEC` is already applied); `then()`'s
  callback receives the completed future itself, not the unwrapped value,
  and does not auto-flatten a `Future<U>`-returning callback; and
  Boost.Thread has no `when_n` or timed-continuation primitive, so
  `collectN`/`delay`/`within` are built on `when_any`-style repeated
  selection and a small shared `boost::asio` timer service respectively.
