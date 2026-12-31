- **A libcoap OSCORE server now reassembles inner Block1.** RFC 8613
  lets a client split the plaintext of a protected request into inner
  blocks, and the libnyoci client does so for anything over 256 bytes.
  cantcoap and libnyoci servers rebuilt the body; libcoap handed the
  first block to the handler, which failed to decode a truncated
  InstallSnapshot. The server now collects the blocks per peer and path,
  answers 2.31 Continue until the last one arrives, and refuses
  out-of-order blocks with 4.08 and oversize bodies with 4.13. The number
  of open assemblies is capped at `max_concurrent_sessions`.
