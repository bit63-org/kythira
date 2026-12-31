- Plain-TCP RPC and gossip writes use `MSG_NOSIGNAL`, so a peer that hangs
  up before the reply no longer kills the process with SIGPIPE, and frame
  readers grow their buffer as bytes arrive instead of allocating the
  announced length (up to 64 MiB) up front.
