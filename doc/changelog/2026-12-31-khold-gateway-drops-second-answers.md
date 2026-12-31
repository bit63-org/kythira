- **A khold gateway can no longer be wedged by a part answered twice.**
  A local group or forward link that answered one part twice made the
  gateway count that part out of its in-flight total twice; the counter
  wrapped below zero and the gateway queued every later part for good.
  The gateway and the gateway-only forward group now take only a part's
  first answer and count any second one (`duplicate_answers`). The
  daemon's forward link already answers once; the in-process link in
  `khold_node_server_test` did not when a member refused its HELLO,
  which made the gateway and version 1 cases fail about one run in
  three.
