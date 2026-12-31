- **State machine examples completed**: `replicated_log_state_machine` and
  `distributed_lock_state_machine` brought up to parity with
  `counter`/`register` (test targets, `CMakeLists.txt` wiring). Found and
  fixed a determinism defect in `distributed_lock_state_machine::apply()`:
  it called `std::chrono::steady_clock::now()` to compute lock expiry, which
  is non-deterministic across Raft replicas (clock skew, GC pauses,
  different machines) and violates the `state_machine` concept's requirement
  that every replica reach identical state from the same command at the same
  log index. Replaced wall-clock expiry with log-index-based expiry
  (`expiry_index = acquire_index + timeout_entries`), using the `index`
  argument `apply()` already receives — the one value every replica is
  guaranteed to agree on. The `ACQUIRE` command's third argument is renamed
  `timeout_ms` → `timeout_entries` to match; `include/raft/examples/README.md`
  and this file both updated accordingly. New
  `tests/replicated_log_state_machine_test.cpp` and
  `tests/distributed_lock_state_machine_test.cpp` mirror the existing
  counter/register test structure, each with a `static_assert` against
  `kythira::state_machine` to catch future signature drift at compile time;
  distributed lock's suite includes a dedicated determinism test applying
  the same command sequence — including an expiry and re-acquisition — to
  two independent instances and asserting byte-identical `get_state()` after
  every command.
