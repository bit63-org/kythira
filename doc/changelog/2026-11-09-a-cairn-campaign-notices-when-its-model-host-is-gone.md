- **A Cairn campaign notices when its model host is gone.** The driver
  checks the host over SSH before each run and while bootstrapping, and
  ends with `HOST_LOST` instead of retrying against a dead upstream. M3's
  GPU host powered itself off near the end of run 3, and run 4 spent
  three bootstrap attempts on 502s that read as parse failures.
