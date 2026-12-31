- **`kythira-redis-migrate`, the stand-alone migration tool.** It copies
  between any two RESP endpoints (standalone or cluster, `MATCH`, `DB`,
  `RATE`, `ON-CONFLICT`) and imports an RDB file into one, with the
  checkpoint in a local file so that a stopped run resumes. It falls back
  to type-by-type writes for older targets
  (`.kiro/specs/redis-migration-tooling/` task 8, Requirement 11.4).
