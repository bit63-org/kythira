- **Membership change (joint consensus) spec verified complete**: all 20 tasks
  in `.kiro/specs/membership-change/` were found already substantially
  implemented in the codebase — this spec's tracking document had simply
  never been updated to reflect that. Verified every task against
  `requirements.md` by direct code reading; the one genuine gap
  (`tests/node_recovery_unit_test.cpp`, task 20) was added, covering
  no-persisted-state, term+voted_for-only, snapshot-only, and
  snapshot-plus-trailing-log-entries restart scenarios (including a
  configuration log entry correctly overriding the snapshot's own
  configuration per Requirement 8.3).
