- **The stale-run sweep always uses `main`'s rules.** A sweep started by
  a pull request ran the canceller from that PR merged into its base,
  and a stacked PR's base is another PR's branch, so its copy predated
  #1468. One such sweep cancelled the first `main` CI run after #1468
  at 4 h 38 min, with 5 jobs done. The workflow still tests the PR's copy
  of the rules but now runs the copy checked out from `main`.
