- **A khold stripe group elects again when its leader dies mid-write.**
  A witness writes no blocks, so it is usually a few entries ahead of the
  other data replica. When the leader died at such a moment, the witness
  refused every vote for the surviving data replica because its log was
  shorter, and since a witness never campaigns the group never elected
  again: the volume hung and its server could not be retired. Under the
  default `all_in_sync` commit rule none of those entries can have
  committed while that replica is in sync, so the witness now votes for
  it; it still refuses a replica recorded lagging, which is the case that
  must stop the group. The khold "controller, one server lost" container
  scenario hit this intermittently.
