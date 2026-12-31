- **libnyoci no longer truncates a peer's 1024-byte blocks.** libnyoci read
  every datagram, DTLS records included, into a 1032-byte buffer, below
  RFC 7252's 1152-byte message size, and processed a cut-off datagram as if
  it were whole. A libcoap or cantcoap client's 1024-byte Block1 block was
  therefore reassembled wrong (4.08) in the clear, and failed to decrypt
  (timeout) over DTLS. The overlay port's new patch 0003 raises the buffer
  to 1288 bytes and drops truncated datagrams.
