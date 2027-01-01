- **khold rebuilds give way to guest I/O, and a full Raft log fails the
  store.** A group that served a guest read or write in the last 200 ms
  now reconciles at 50 MiB/s instead of 200, and every group on a server
  shares a 400 MiB/s rebuild budget, so a server loss that rebuilds many
  groups onto one server no longer multiplies the pace. A Raft log write
  that throws, as the binary log engine does on a full device, now fails
  the member's store, so the member reports `media_error` and a leader
  hands leadership over, as for any other store failure; before, the
  error only reached Raft, and the member kept leading with a log that
  could take nothing.
