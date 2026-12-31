- **Started `main` CI runs really finish now.** The stale-run sweep was
  meant to stop cancelling a `main` run once it had started (PR #1448),
  but it judged "started" by the run's own status, and a run whose
  hosted jobs are done while its bit63 jobs wait for a runner still
  reports `queued`. All 12 main CI runs after #1448 were cancelled that
  way, one after 1 h 39 min of building. `scripts/cancel_stale_runs.py`
  now asks the run's jobs whether any has started.
