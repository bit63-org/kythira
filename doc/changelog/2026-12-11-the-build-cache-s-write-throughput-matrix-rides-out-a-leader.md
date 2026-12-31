- **The build cache's write-throughput matrix rides out a leader
  election.** The container scenario's client retried a PUT the cache
  answered 503 at most four times with pauses of 0.1 to 0.5 s, so it gave
  up about 2 s after the first refusal. On a loaded CI runner an election
  takes longer than that, and `write_throughput_matrix` lost 3 to 19 PUTs
  a run in one cell on main (runs 47962405733, 48197059492 and
  48494651052; `put_no_leader` and `put_commit_refused` in the refusal
  counters). `matrix_put` now makes six attempts, backing off from 0.25 s
  and doubling to 4 s with a little jitter, as sccache and vcpkg do; every
  first answer is still reported.
