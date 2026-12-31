- **cantcoap serves responses larger than one block.** Its Block2
  continuations carry no request body, and the stateless server ran the
  handler again on the empty body and answered 5.00, so no RPC response over
  `max_block_size` ever arrived. The server now keeps a multi-block response
  for its continuations, keyed by peer and token.
