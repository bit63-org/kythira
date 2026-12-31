- **Cairn's liveness check waits for the heal.** `check.run` with
  `liveness` now returns `not_judged`, names the faults the schedule log
  says may still be in place, and records no violation until `run.reset`
  has healed them, as Requirement 5.3 and the liveness project's goal
  define it. M3 run 2's liveness flag replayed 0/3 under its faults
  (recovery about 5 s against a 6 s bound) and 0/3 healed (0.1 s).
