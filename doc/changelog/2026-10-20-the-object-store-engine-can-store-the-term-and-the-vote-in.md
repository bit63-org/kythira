- **The object-store engine can store the term and the vote in one object,
  and moves an existing bucket to that layout in place.** With
  `hard_state_layout::combined`, `<prefix>/term` holds
  `{"term":…,"voted_for":…}` and every hard-state write is one PUT. On a
  bucket a default engine wrote, the first hard-state write PUTs that record
  over the decimal `term`, then marks `voted_for` as `retired`. Under
  fencing both PUTs are conditional on the versions the engine loaded, so a
  duplicate node still on the old layout is caught. A crash at any point
  leaves state that this build reads as the old pair or the new one. An
  older binary reads the old pair or refuses to start with `corrupt object
  <prefix>/term`. The runbook in `doc/cloud_object_persistence.md` says why
  that refusal is the rollback guard and not damage. Take a backup before
  switching: it is the way back to an older binary.
