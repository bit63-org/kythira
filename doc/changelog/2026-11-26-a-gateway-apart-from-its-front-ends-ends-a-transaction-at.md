- **A gateway apart from its front ends ends a transaction at EXEC even
  when the front end is lost under it.** It answered the client's EXEC
  with `-ERR outcome unknown` but kept the connection in `MULTI`, so
  every later command on it answered `+QUEUED` and never ran. EXEC or
  DISCARD the gateway answers itself now drops the queue and the watch,
  and an EXEC no front end could take answers `EXECABORT` rather than
  `TRYAGAIN`, since a retried EXEC would find no transaction.
