- **Redis streams gain `XREAD` and `XINFO`, and work in `MULTI` and
  scripts.** `XREAD` reads streams on any group, and with `BLOCK` it
  waits for an `XADD` the way the blocking pops wait. `XINFO STREAM`,
  `GROUPS`, `CONSUMERS` and `HELP` answer as Redis 7.4 does, except that
  the radix-tree counts describe Kythira's own 128-entry runs. A stream
  command in a script on a group below format level 9 gets the format
  refusal.
