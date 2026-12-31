- **Cairn campaigns release the GPU host when they finish, and the
  reporter drops every argument error.** `m1-campaign.sh` (and so
  `m2-hunt.sh`) powers the model host off over `CAIRN_LLM_SSH` once the
  last run is saved, unless `--keep-host` is given, rather than leaving
  it to the MAX_MINUTES cap. `chaos_ctl report` now counts
  `fault.s3` argument errors and an out-of-range `fault.drop` loss as
  refused, as it already did for every other tool's argument checks.
