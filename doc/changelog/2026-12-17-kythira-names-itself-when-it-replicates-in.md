- **Kythira names itself when it replicates in.** `REPLICAOF` now sends
  `CLIENT SETINFO LIB-NAME kythira-migrate` and asks the primary's
  `INFO server`, recording what it is in the job's `peer`, as copies
  already did (Requirement 1.5).
