- **One Block1 reassembler for all three backends.**
  `raft/coap_block1_assembly.hpp` holds partial bodies per peer and path,
  capped at `max_concurrent_sessions` uploads and `max_request_size` bytes.
  It replaces the libcoap OSCORE server's own map and the libnyoci OSCORE
  server's single buffer. That single buffer let two peers' uploads
  interleave.
