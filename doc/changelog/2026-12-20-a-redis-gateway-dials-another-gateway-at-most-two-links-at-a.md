- **A Redis gateway dials another gateway at most two links at a time.**
  When a shard's leader moved, every forward on a node with no idle link
  to the new leader's gateway dialled it at once, each AUTH ran that
  gateway's KDF, and past its AUTH admission limit the excess was refused
  ("too many concurrent authentication attempts"). The refused forwards
  dialled again on their next round, and the storm held every admission
  slot, so clients' own AUTH was refused too. Now the other callers wait
  for one of the two links being dialled.
