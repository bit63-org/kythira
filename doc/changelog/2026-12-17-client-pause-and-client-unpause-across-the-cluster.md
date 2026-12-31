- **`CLIENT PAUSE` and `CLIENT UNPAUSE` across the cluster.** A pause
  is a catalog record every gateway applies before `CLIENT PAUSE`
  answers, so clients are held on whichever gateway they use: `WRITE`
  holds writes and commands that may write (scripts, functions,
  `PUBLISH`, an `EXEC` whose queue writes), `ALL` holds every client
  command; held commands wait unanswered and run when the pause ends
  or `UNPAUSE` lifts it from any gateway. The deadline lives in the
  record, so it ends on time even if the gateway that set it dies. The
  migration runbooks use it for the cut-over out of Kythira
  (`.kiro/specs/redis-migration-tooling/` task 11c).
