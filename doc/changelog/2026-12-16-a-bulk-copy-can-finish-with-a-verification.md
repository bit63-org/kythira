- **A bulk copy can finish with a verification.** `KYTHIRA.MIGRATE
  FROM|TO ... VERIFY` starts a full `VERIFY` job against the same
  endpoint when the copy is done and names it in the copy's `verify-job`
  option (`.kiro/specs/redis-migration-tooling/` task 8, Requirement 9.3).
